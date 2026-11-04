//! Programs Windows launches at sign-in (registry Run keys + Startup folders),
//! with enable/disable via the same `StartupApproved` registry values Task
//! Manager's Startup tab uses. Disabling never deletes the entry or the
//! program, so it is always reversible.

use serde::{Deserialize, Serialize};

use crate::powershell;
use crate::security::one_or_many;

#[derive(Debug, Serialize, Deserialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct StartupEntry {
    /// `"<source>|<name>"`, stable across scans.
    #[serde(default)]
    pub id: String,
    pub source: String,
    pub name: String,
    pub command: String,
    pub location: String,
    /// `"user"` (current account, no elevation needed) or `"machine"`.
    pub scope: String,
    pub enabled: bool,
    #[serde(default)]
    pub can_toggle: bool,
}

#[derive(Debug, Serialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct StartupReport {
    pub supported: bool,
    pub is_admin: bool,
    pub entries: Vec<StartupEntry>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawStartup {
    #[serde(default)]
    is_admin: bool,
    #[serde(default, deserialize_with = "one_or_many")]
    entries: Vec<StartupEntry>,
}

/// Where each source's enabled/disabled flag lives. Kept on the Rust side so
/// the frontend can only ever name a source, never an arbitrary registry key.
const APPROVED_BASE: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved";

fn approved_key_for_source(source: &str) -> Option<String> {
    let (hive, sub) = match source {
        "hkcu-run" => ("HKCU", "Run"),
        "hklm-run" => ("HKLM", "Run"),
        "hklm-run32" => ("HKLM", "Run32"),
        "user-folder" => ("HKCU", "StartupFolder"),
        "common-folder" => ("HKLM", "StartupFolder"),
        _ => return None,
    };
    Some(format!(r"{hive}:\{APPROVED_BASE}\{sub}"))
}

pub fn list_startup_entries() -> Result<StartupReport, String> {
    if std::env::consts::OS != "windows" {
        return Ok(StartupReport { supported: false, is_admin: false, entries: vec![] });
    }
    let output = powershell::run_script(LIST_SCRIPT, &[], powershell::DEFAULT_TIMEOUT)?;
    parse_startup_report(&output)
}

pub fn parse_startup_report(json: &str) -> Result<StartupReport, String> {
    let raw: RawStartup =
        serde_json::from_str(json).map_err(|e| format!("Could not parse startup probe output: {e}"))?;
    let mut entries: Vec<StartupEntry> = raw
        .entries
        .into_iter()
        .filter(|e| approved_key_for_source(&e.source).is_some())
        .map(|mut e| {
            e.id = format!("{}|{}", e.source, e.name);
            e.can_toggle = e.scope == "user" || raw.is_admin;
            e
        })
        .collect();
    entries.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
    Ok(StartupReport { supported: true, is_admin: raw.is_admin, entries })
}

pub fn set_startup_entry_enabled(id: &str, enabled: bool) -> Result<(), String> {
    // Re-list rather than trusting the id: only an entry that actually exists
    // right now, from a known source, can be toggled.
    let report = list_startup_entries()?;
    let entry = report
        .entries
        .iter()
        .find(|e| e.id == id)
        .ok_or_else(|| "Startup entry not found — rescan and try again".to_string())?;
    if !entry.can_toggle {
        return Err("This entry applies to all users; restart the app as administrator to change it".into());
    }
    let key = approved_key_for_source(&entry.source).ok_or("Unknown startup source")?;

    // Values reach the script only through the environment, never by string
    // interpolation, so a malicious entry name can't inject PowerShell.
    let output = powershell::run_script(
        TOGGLE_SCRIPT,
        &[("ENC_KEY", key.as_str()), ("ENC_NAME", entry.name.as_str()), ("ENC_ENABLE", if enabled { "1" } else { "0" })],
        powershell::DEFAULT_TIMEOUT,
    )?;
    if output.trim() == "ok" {
        Ok(())
    } else {
        Err(if output.is_empty() { "Failed to update the startup entry".into() } else { output })
    }
}

const LIST_SCRIPT: &str = r#"
$identity = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
$isAdmin = $identity.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$approvedBase = 'SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved'
$providerProps = @('PSPath', 'PSParentPath', 'PSChildName', 'PSDrive', 'PSProvider')

# An entry is enabled unless its StartupApproved value has the low bit of the
# first byte set (0x03 / 0x07 = disabled), which is what Task Manager writes.
function IsApproved($Path, $Name) {
  try {
    $bytes = (Get-ItemProperty -LiteralPath $Path -Name $Name -ErrorAction Stop).$Name
    if ($bytes -is [byte[]] -and $bytes.Length -gt 0) { ($bytes[0] -band 1) -eq 0 } else { $true }
  } catch { $true }
}

$registrySources = @(
  @{ id = 'hkcu-run'; label = 'Registry (current user)'; scope = 'user'; key = 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'; approved = "HKCU:\$approvedBase\Run" },
  @{ id = 'hklm-run'; label = 'Registry (all users)'; scope = 'machine'; key = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'; approved = "HKLM:\$approvedBase\Run" },
  @{ id = 'hklm-run32'; label = 'Registry (all users, 32-bit)'; scope = 'machine'; key = 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run'; approved = "HKLM:\$approvedBase\Run32" }
)
$folderSources = @(
  @{ id = 'user-folder'; label = 'Startup folder (current user)'; scope = 'user'; path = [Environment]::GetFolderPath('Startup'); approved = "HKCU:\$approvedBase\StartupFolder" },
  @{ id = 'common-folder'; label = 'Startup folder (all users)'; scope = 'machine'; path = [Environment]::GetFolderPath('CommonStartup'); approved = "HKLM:\$approvedBase\StartupFolder" }
)

$entries = New-Object System.Collections.Generic.List[object]
foreach ($s in $registrySources) {
  $props = Get-ItemProperty -LiteralPath $s.key
  if ($props -eq $null) { continue }
  foreach ($p in $props.PSObject.Properties) {
    if ($providerProps -contains $p.Name) { continue }
    $entries.Add([pscustomobject]@{ source = $s.id; name = [string]$p.Name; command = [string]$p.Value; location = $s.label; scope = $s.scope; enabled = (IsApproved $s.approved $p.Name) })
  }
}

$shell = New-Object -ComObject WScript.Shell
foreach ($s in $folderSources) {
  if (-not $s.path -or -not (Test-Path -LiteralPath $s.path)) { continue }
  foreach ($f in Get-ChildItem -LiteralPath $s.path -File -Force) {
    if ($f.Name -ieq 'desktop.ini') { continue }
    $command = $f.FullName
    if ($f.Extension -ieq '.lnk') {
      try { $link = $shell.CreateShortcut($f.FullName); $command = ("$($link.TargetPath) $($link.Arguments)").Trim() } catch {}
    }
    $entries.Add([pscustomobject]@{ source = $s.id; name = $f.Name; command = $command; location = $s.label; scope = $s.scope; enabled = (IsApproved $s.approved $f.Name) })
  }
}

[pscustomobject]@{ isAdmin = $isAdmin; entries = $entries.ToArray() } | ConvertTo-Json -Depth 4 -Compress
"#;

const TOGGLE_SCRIPT: &str = r#"
try {
  $key = $env:ENC_KEY
  if (-not (Test-Path -LiteralPath $key)) { New-Item -Path $key -Force -ErrorAction Stop | Out-Null }
  $flag = if ($env:ENC_ENABLE -eq '1') { 2 } else { 3 }
  [byte[]]$bytes = @($flag, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
  New-ItemProperty -LiteralPath $key -Name $env:ENC_NAME -PropertyType Binary -Value $bytes -Force -ErrorAction Stop | Out-Null
  'ok'
} catch {
  $_.Exception.Message
}
"#;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn assigns_ids_and_toggle_rights_by_scope() {
        let json = r#"{"isAdmin":false,"entries":[
            {"source":"hklm-run","name":"SecurityHealth","command":"x.exe","location":"Registry (all users)","scope":"machine","enabled":true},
            {"source":"hkcu-run","name":"OneDrive","command":"y.exe","location":"Registry (current user)","scope":"user","enabled":false}]}"#;
        let report = parse_startup_report(json).unwrap();
        assert_eq!(report.entries.len(), 2);
        let onedrive = report.entries.iter().find(|e| e.name == "OneDrive").unwrap();
        assert_eq!(onedrive.id, "hkcu-run|OneDrive");
        assert!(onedrive.can_toggle);
        assert!(!onedrive.enabled);
        let health = report.entries.iter().find(|e| e.name == "SecurityHealth").unwrap();
        assert!(!health.can_toggle, "machine-wide entries need admin");
    }

    #[test]
    fn drops_entries_from_unknown_sources() {
        let json = r#"{"isAdmin":true,"entries":{"source":"evil","name":"x","command":"","location":"","scope":"user","enabled":true}}"#;
        assert!(parse_startup_report(json).unwrap().entries.is_empty());
    }

    #[test]
    fn approved_keys_only_exist_for_known_sources() {
        assert!(approved_key_for_source("hkcu-run").unwrap().starts_with(r"HKCU:\SOFTWARE"));
        assert!(approved_key_for_source(r"..\..\Policies").is_none());
    }
}
