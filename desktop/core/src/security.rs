//! Windows security posture checks (Defender, firewall, BitLocker, UAC, ...).
//!
//! Split in two so the logic is testable on any host: `collect_raw_posture`
//! gathers facts through one PowerShell script (Windows only), and the pure
//! `evaluate` turns those facts into graded checks and a score. Every probe
//! is chosen to work without administrator rights where possible; a fact the
//! script couldn't read comes back as `None` and is graded `Unknown` rather
//! than guessed.

use serde::{Deserialize, Serialize};

use crate::powershell;

#[derive(Debug, Serialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum CheckStatus {
    Pass,
    Warn,
    Fail,
    Unknown,
}

#[derive(Debug, Serialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct SecurityCheck {
    pub id: String,
    pub category: String,
    pub title: String,
    pub status: CheckStatus,
    pub detail: String,
    pub remediation: Option<String>,
    /// Relative importance in the score (1 = minor, 3 = critical).
    pub weight: u8,
}

#[derive(Debug, Serialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct SecurityReport {
    pub supported: bool,
    /// 0-100, computed over checks whose status is known. `None` when no
    /// check could be graded at all.
    pub score: Option<u8>,
    pub os_name: Option<String>,
    pub os_build: Option<String>,
    pub is_admin: bool,
    pub checks: Vec<SecurityCheck>,
    pub error: Option<String>,
}

/// Facts as reported by the PowerShell probe. Field names match the JSON keys
/// the script emits; everything is optional because any individual probe may
/// fail (missing cmdlet, no permission, policy-disabled service, ...).
#[derive(Debug, Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct RawPosture {
    pub os_name: Option<String>,
    pub os_build: Option<String>,
    pub is_admin: Option<bool>,
    pub defender_antivirus_enabled: Option<bool>,
    pub defender_realtime_enabled: Option<bool>,
    pub defender_tamper_protected: Option<bool>,
    pub defender_signature_age_days: Option<i64>,
    #[serde(deserialize_with = "one_or_many")]
    pub antivirus_products: Vec<AntivirusProduct>,
    #[serde(deserialize_with = "one_or_many")]
    pub firewall_profiles: Vec<FirewallProfile>,
    /// Shell `System.Volume.BitLockerProtection` value (1 = on, 2 = off,
    /// 3 = encrypting, 5 = suspended, 6 = on/locked), or the
    /// `Get-BitLockerVolume` status mapped onto the same codes.
    pub bitlocker_protection: Option<i64>,
    pub uac_enabled: Option<bool>,
    pub uac_consent_prompt_admin: Option<i64>,
    pub secure_boot_enabled: Option<bool>,
    pub days_since_last_update: Option<i64>,
    pub smb1_enabled: Option<bool>,
    pub rdp_enabled: Option<bool>,
    pub rdp_nla_required: Option<bool>,
    pub auto_logon_with_stored_password: Option<bool>,
    pub guest_account_enabled: Option<bool>,
    pub smartscreen_enabled: Option<bool>,
}

#[derive(Debug, Deserialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct AntivirusProduct {
    pub name: String,
    pub enabled: bool,
    pub up_to_date: bool,
}

#[derive(Debug, Deserialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct FirewallProfile {
    pub name: String,
    pub enabled: bool,
}

/// Older PowerShell versions collapse a one-element array to a bare object
/// and an empty one to `null` in `ConvertTo-Json`; accept all three shapes.
pub(crate) fn one_or_many<'de, D, T>(deserializer: D) -> Result<Vec<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum OneOrMany<T> {
        Many(Vec<T>),
        One(T),
    }
    Ok(match Option::<OneOrMany<T>>::deserialize(deserializer)? {
        None => vec![],
        Some(OneOrMany::Many(items)) => items,
        Some(OneOrMany::One(item)) => vec![item],
    })
}

pub fn run_security_checks() -> SecurityReport {
    if std::env::consts::OS != "windows" {
        return SecurityReport {
            supported: false,
            score: None,
            os_name: None,
            os_build: None,
            is_admin: false,
            checks: vec![],
            error: Some("Security checks are currently implemented for Windows only".into()),
        };
    }

    match collect_raw_posture() {
        Ok(raw) => evaluate(&raw),
        Err(error) => SecurityReport {
            supported: true,
            score: None,
            os_name: None,
            os_build: None,
            is_admin: false,
            checks: vec![],
            error: Some(error),
        },
    }
}

pub fn collect_raw_posture() -> Result<RawPosture, String> {
    let output = powershell::run_script(POSTURE_SCRIPT, &[], powershell::DEFAULT_TIMEOUT)?;
    parse_raw_posture(&output)
}

pub fn parse_raw_posture(json: &str) -> Result<RawPosture, String> {
    serde_json::from_str(json).map_err(|e| format!("Could not parse security probe output: {e}"))
}

pub fn evaluate(raw: &RawPosture) -> SecurityReport {
    let checks = vec![
        antivirus_check(raw),
        defender_signatures_check(raw),
        tamper_protection_check(raw),
        firewall_check(raw),
        bitlocker_check(raw),
        uac_check(raw),
        secure_boot_check(raw),
        windows_update_check(raw),
        smartscreen_check(raw),
        smb1_check(raw),
        rdp_check(raw),
        auto_logon_check(raw),
        guest_account_check(raw),
    ];

    SecurityReport {
        supported: true,
        score: score(&checks),
        os_name: raw.os_name.clone(),
        os_build: raw.os_build.clone(),
        is_admin: raw.is_admin.unwrap_or(false),
        checks,
        error: None,
    }
}

/// Weighted share of passing checks; a `Warn` earns half credit. Unknown
/// checks are excluded so missing permissions don't masquerade as failures.
pub fn score(checks: &[SecurityCheck]) -> Option<u8> {
    let (earned, possible) = checks.iter().fold((0u32, 0u32), |(earned, possible), c| {
        let w = u32::from(c.weight) * 2;
        match c.status {
            CheckStatus::Pass => (earned + w, possible + w),
            CheckStatus::Warn => (earned + w / 2, possible + w),
            CheckStatus::Fail => (earned, possible + w),
            CheckStatus::Unknown => (earned, possible),
        }
    });
    (possible > 0).then(|| ((earned * 100 + possible / 2) / possible) as u8)
}

struct CheckSpec {
    id: &'static str,
    category: &'static str,
    title: &'static str,
    weight: u8,
}

fn check(spec: CheckSpec, status: CheckStatus, detail: impl Into<String>, remediation: Option<&str>) -> SecurityCheck {
    SecurityCheck {
        id: spec.id.into(),
        category: spec.category.into(),
        title: spec.title.into(),
        status,
        detail: detail.into(),
        // Only attach a fix when there's something to fix.
        remediation: match status {
            CheckStatus::Pass => None,
            _ => remediation.map(str::to_string),
        },
        weight: spec.weight,
    }
}

const UNREADABLE: &str = "Could not be read (may require running as administrator)";

fn antivirus_check(raw: &RawPosture) -> SecurityCheck {
    let spec = CheckSpec { id: "antivirus", category: "Malware protection", title: "Antivirus real-time protection", weight: 3 };
    let fix = Some("Open Windows Security > Virus & threat protection and turn on Real-time protection.");

    if raw.defender_realtime_enabled == Some(true) && raw.defender_antivirus_enabled != Some(false) {
        return check(spec, CheckStatus::Pass, "Microsoft Defender real-time protection is on", fix);
    }
    // Defender goes passive when another AV is registered with Security
    // Center — that's a healthy configuration, not a failure.
    if let Some(product) = raw.antivirus_products.iter().find(|p| p.enabled && !is_defender(&p.name)) {
        return check(spec, CheckStatus::Pass, format!("{} is active", product.name), fix);
    }
    match raw.defender_realtime_enabled {
        Some(false) => check(spec, CheckStatus::Fail, "No antivirus is providing real-time protection", fix),
        _ if raw.antivirus_products.iter().any(|p| p.enabled) => {
            check(spec, CheckStatus::Pass, "An antivirus product reports itself as enabled", fix)
        }
        _ if !raw.antivirus_products.is_empty() => {
            check(spec, CheckStatus::Fail, "Antivirus products are installed but none is enabled", fix)
        }
        _ => check(spec, CheckStatus::Unknown, UNREADABLE, fix),
    }
}

fn is_defender(name: &str) -> bool {
    let lower = name.to_lowercase();
    lower.contains("defender") || lower.contains("windows security")
}

fn defender_signatures_check(raw: &RawPosture) -> SecurityCheck {
    let spec = CheckSpec { id: "av-signatures", category: "Malware protection", title: "Antivirus definitions up to date", weight: 2 };
    let fix = Some("Open Windows Security > Virus & threat protection > Protection updates and click Check for updates.");

    let third_party_active = raw.antivirus_products.iter().any(|p| p.enabled && !is_defender(&p.name));
    if third_party_active {
        let stale: Vec<_> = raw
            .antivirus_products
            .iter()
            .filter(|p| p.enabled && !p.up_to_date)
            .map(|p| p.name.as_str())
            .collect();
        return if stale.is_empty() {
            check(spec, CheckStatus::Pass, "Active antivirus reports up-to-date definitions", fix)
        } else {
            check(spec, CheckStatus::Fail, format!("Out-of-date definitions: {}", stale.join(", ")), fix)
        };
    }

    match raw.defender_signature_age_days {
        Some(days) if days <= 3 => check(spec, CheckStatus::Pass, format!("Definitions are {days} day(s) old"), fix),
        Some(days) if days <= 7 => check(spec, CheckStatus::Warn, format!("Definitions are {days} days old"), fix),
        Some(days) => check(spec, CheckStatus::Fail, format!("Definitions are {days} days old"), fix),
        None => check(spec, CheckStatus::Unknown, UNREADABLE, fix),
    }
}

fn tamper_protection_check(raw: &RawPosture) -> SecurityCheck {
    let spec = CheckSpec { id: "tamper-protection", category: "Malware protection", title: "Defender tamper protection", weight: 1 };
    let fix = Some("Open Windows Security > Virus & threat protection settings and turn on Tamper Protection.");

    if raw.antivirus_products.iter().any(|p| p.enabled && !is_defender(&p.name)) {
        return check(spec, CheckStatus::Pass, "Not applicable: a third-party antivirus is active", fix);
    }
    match raw.defender_tamper_protected {
        Some(true) => check(spec, CheckStatus::Pass, "Tamper protection is on", fix),
        Some(false) => check(spec, CheckStatus::Warn, "Tamper protection is off", fix),
        None => check(spec, CheckStatus::Unknown, UNREADABLE, fix),
    }
}

fn firewall_check(raw: &RawPosture) -> SecurityCheck {
    let spec = CheckSpec { id: "firewall", category: "Network", title: "Firewall enabled on all profiles", weight: 3 };
    let fix = Some("Open Windows Security > Firewall & network protection and turn the firewall on for each network profile.");

    if raw.firewall_profiles.is_empty() {
        return check(spec, CheckStatus::Unknown, UNREADABLE, fix);
    }
    let disabled: Vec<_> = raw.firewall_profiles.iter().filter(|p| !p.enabled).map(|p| p.name.as_str()).collect();
    if disabled.is_empty() {
        check(spec, CheckStatus::Pass, "Domain, private and public profiles are protected", fix)
    } else if disabled.iter().any(|n| n.eq_ignore_ascii_case("public")) {
        check(spec, CheckStatus::Fail, format!("Firewall is off for: {}", disabled.join(", ")), fix)
    } else {
        check(spec, CheckStatus::Warn, format!("Firewall is off for: {}", disabled.join(", ")), fix)
    }
}

fn bitlocker_check(raw: &RawPosture) -> SecurityCheck {
    let spec = CheckSpec { id: "bitlocker", category: "Data protection", title: "System drive encrypted (BitLocker)", weight: 3 };
    let fix = Some("Search for \"Manage BitLocker\" (or \"Device encryption\" in Settings > Privacy & security) and turn it on for the system drive.");

    match raw.bitlocker_protection {
        Some(1) | Some(6) => check(spec, CheckStatus::Pass, "The system drive is encrypted and protected", fix),
        Some(3) => check(spec, CheckStatus::Warn, "Encryption is in progress", fix),
        Some(5) => check(spec, CheckStatus::Warn, "BitLocker protection is suspended", fix),
        Some(2) => check(spec, CheckStatus::Fail, "The system drive is not encrypted", fix),
        Some(other) if other != 0 => check(spec, CheckStatus::Warn, format!("Unrecognized BitLocker state ({other})"), fix),
        _ => check(spec, CheckStatus::Unknown, "BitLocker is unavailable on this edition or could not be read", fix),
    }
}

fn uac_check(raw: &RawPosture) -> SecurityCheck {
    let spec = CheckSpec { id: "uac", category: "Accounts", title: "User Account Control", weight: 3 };
    let fix = Some("Search for \"Change User Account Control settings\" and set it to at least the default level.");

    match (raw.uac_enabled, raw.uac_consent_prompt_admin) {
        (Some(false), _) => check(spec, CheckStatus::Fail, "UAC is disabled", fix),
        // 0 = elevate without prompting: UAC is on in name only.
        (Some(true), Some(0)) => check(spec, CheckStatus::Warn, "UAC elevates administrators without prompting", fix),
        (Some(true), _) => check(spec, CheckStatus::Pass, "UAC is enabled", fix),
        (None, _) => check(spec, CheckStatus::Unknown, UNREADABLE, fix),
    }
}

fn secure_boot_check(raw: &RawPosture) -> SecurityCheck {
    let spec = CheckSpec { id: "secure-boot", category: "Device", title: "Secure Boot", weight: 2 };
    let fix = Some("Enable Secure Boot in your PC's UEFI/BIOS firmware settings.");

    match raw.secure_boot_enabled {
        Some(true) => check(spec, CheckStatus::Pass, "Secure Boot is on", fix),
        Some(false) => check(spec, CheckStatus::Warn, "Secure Boot is off or unsupported (legacy BIOS)", fix),
        None => check(spec, CheckStatus::Unknown, UNREADABLE, fix),
    }
}

fn windows_update_check(raw: &RawPosture) -> SecurityCheck {
    let spec = CheckSpec { id: "windows-update", category: "Device", title: "Recent Windows updates", weight: 3 };
    let fix = Some("Open Settings > Windows Update and install available updates.");

    match raw.days_since_last_update {
        Some(days) if days <= 35 => check(spec, CheckStatus::Pass, format!("Last update installed {days} day(s) ago"), fix),
        Some(days) if days <= 60 => check(spec, CheckStatus::Warn, format!("Last update installed {days} days ago"), fix),
        Some(days) => check(spec, CheckStatus::Fail, format!("Last update installed {days} days ago"), fix),
        None => check(spec, CheckStatus::Unknown, "Update history could not be read", fix),
    }
}

fn smartscreen_check(raw: &RawPosture) -> SecurityCheck {
    let spec = CheckSpec { id: "smartscreen", category: "Malware protection", title: "SmartScreen for apps and files", weight: 1 };
    let fix = Some("Open Windows Security > App & browser control > Reputation-based protection and turn on \"Check apps and files\".");

    match raw.smartscreen_enabled {
        Some(true) => check(spec, CheckStatus::Pass, "SmartScreen checks downloaded apps and files", fix),
        Some(false) => check(spec, CheckStatus::Warn, "SmartScreen is off", fix),
        None => check(spec, CheckStatus::Unknown, UNREADABLE, fix),
    }
}

fn smb1_check(raw: &RawPosture) -> SecurityCheck {
    let spec = CheckSpec { id: "smb1", category: "Network", title: "Legacy SMBv1 file sharing disabled", weight: 2 };
    let fix = Some("Run \"Turn Windows features on or off\" and uncheck \"SMB 1.0/CIFS File Sharing Support\".");

    match raw.smb1_enabled {
        Some(false) => check(spec, CheckStatus::Pass, "SMBv1 is disabled", fix),
        Some(true) => check(spec, CheckStatus::Fail, "SMBv1 is enabled (exploited by WannaCry-style worms)", fix),
        None => check(spec, CheckStatus::Unknown, UNREADABLE, fix),
    }
}

fn rdp_check(raw: &RawPosture) -> SecurityCheck {
    let spec = CheckSpec { id: "rdp", category: "Network", title: "Remote Desktop exposure", weight: 2 };
    let fix = Some("If you don't use it, turn off Settings > System > Remote Desktop. Otherwise require Network Level Authentication.");

    match (raw.rdp_enabled, raw.rdp_nla_required) {
        (Some(false), _) => check(spec, CheckStatus::Pass, "Remote Desktop is off", fix),
        (Some(true), Some(false)) => {
            check(spec, CheckStatus::Fail, "Remote Desktop is on without Network Level Authentication", fix)
        }
        (Some(true), _) => check(spec, CheckStatus::Warn, "Remote Desktop is on (Network Level Authentication required)", fix),
        (None, _) => check(spec, CheckStatus::Unknown, UNREADABLE, fix),
    }
}

fn auto_logon_check(raw: &RawPosture) -> SecurityCheck {
    let spec = CheckSpec { id: "auto-logon", category: "Accounts", title: "No stored auto-logon password", weight: 2 };
    let fix = Some("Run netplwiz and require users to enter a password, or remove DefaultPassword from the Winlogon registry key.");

    match raw.auto_logon_with_stored_password {
        Some(false) => check(spec, CheckStatus::Pass, "Automatic logon with a stored password is not configured", fix),
        Some(true) => check(spec, CheckStatus::Fail, "A plaintext auto-logon password is stored in the registry", fix),
        None => check(spec, CheckStatus::Unknown, UNREADABLE, fix),
    }
}

fn guest_account_check(raw: &RawPosture) -> SecurityCheck {
    let spec = CheckSpec { id: "guest-account", category: "Accounts", title: "Guest account disabled", weight: 1 };
    let fix = Some("Run \"net user Guest /active:no\" from an administrator terminal.");

    match raw.guest_account_enabled {
        Some(false) => check(spec, CheckStatus::Pass, "The built-in Guest account is disabled", fix),
        Some(true) => check(spec, CheckStatus::Fail, "The built-in Guest account is enabled", fix),
        None => check(spec, CheckStatus::Unknown, UNREADABLE, fix),
    }
}

/// Emits a single JSON object matching `RawPosture`. Each probe is isolated
/// so one failure (missing cmdlet, access denied) only nulls its own field.
const POSTURE_SCRIPT: &str = r#"
function Probe([scriptblock]$Block) { try { & $Block } catch { $null } }
function RegValue($Path, $Name) { Probe { (Get-ItemProperty -LiteralPath $Path -Name $Name -ErrorAction Stop).$Name } }

$cv = Probe { Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction Stop }
$identity = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
$mp = Probe { Get-MpComputerStatus -ErrorAction Stop }

$av = @(Probe {
  Get-CimInstance -Namespace 'root/SecurityCenter2' -ClassName AntiVirusProduct -ErrorAction Stop | ForEach-Object {
    $state = [int]$_.productState
    [pscustomobject]@{ name = [string]$_.displayName; enabled = (($state -band 0x1000) -ne 0); upToDate = (($state -band 0x10) -eq 0) }
  }
}) | Where-Object { $_ -ne $null }

$fw = @(Probe {
  Get-NetFirewallProfile -ErrorAction Stop | ForEach-Object { [pscustomobject]@{ name = [string]$_.Name; enabled = ([string]$_.Enabled -eq 'True') } }
}) | Where-Object { $_ -ne $null }

$isAdmin = $identity.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

# The shell property is readable without elevation and fast; the BitLocker
# and SMB cmdlets need admin and take seconds just to fail, so only try them
# when they can succeed.
$bitlocker = Probe {
  $value = (New-Object -ComObject Shell.Application).NameSpace($env:SystemDrive + '\').Self.ExtendedProperty('System.Volume.BitLockerProtection')
  if ($value -ne $null) { [int]$value } else { $null }
}
if ($bitlocker -eq $null -and $isAdmin) {
  $bitlocker = Probe {
    $status = (Get-BitLockerVolume -MountPoint $env:SystemDrive -ErrorAction Stop).ProtectionStatus
    if ([string]$status -eq 'On') { 1 } else { 2 }
  }
}

$policies = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
$enableLua = RegValue $policies 'EnableLUA'
$consentPrompt = RegValue $policies 'ConsentPromptBehaviorAdmin'

$secureBoot = Probe { [bool](Confirm-SecureBootUEFI -ErrorAction Stop) }
if ($secureBoot -eq $null) {
  $sb = RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\State' 'UEFISecureBootEnabled'
  if ($sb -ne $null) { $secureBoot = ([int]$sb -eq 1) }
}

# Get-HotFix lists OS patches only. Windows Update history is the fallback, but
# it must skip the daily Defender definition updates, which would mask a stale OS.
$lastUpdate = Probe { (Get-HotFix -ErrorAction Stop | Where-Object { $_.InstalledOn } | Sort-Object InstalledOn -Descending | Select-Object -First 1).InstalledOn }
if ($lastUpdate -eq $null) {
  $lastUpdate = Probe {
    $searcher = (New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher()
    $count = $searcher.GetTotalHistoryCount()
    if ($count -gt 0) {
      ($searcher.QueryHistory(0, [Math]::Min($count, 200)) |
        Where-Object { $_.ResultCode -eq 2 -and $_.Title -notmatch 'KB2267602|Security Intelligence|Definition' } |
        Sort-Object Date -Descending | Select-Object -First 1).Date
    }
  }
}
$daysSinceUpdate = if ($lastUpdate -ne $null) { [int][Math]::Floor(((Get-Date) - [datetime]$lastUpdate).TotalDays) } else { $null }

$smb1 = if ($isAdmin) { Probe { [bool](Get-SmbServerConfiguration -ErrorAction Stop).EnableSMB1Protocol } } else { $null }
if ($smb1 -eq $null) {
  $smbReg = RegValue 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' 'SMB1'
  # Absent value means the OS default, which is disabled on Windows 10 1709+.
  $smb1 = if ($smbReg -ne $null) { [int]$smbReg -ne 0 } elseif ($cv -ne $null -and [int]$cv.CurrentBuild -ge 16299) { $false } else { $null }
}

$terminalServer = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'
$denyTs = RegValue $terminalServer 'fDenyTSConnections'
$nla = RegValue "$terminalServer\WinStations\RDP-Tcp" 'UserAuthentication'

$winlogon = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
$autoAdmin = RegValue $winlogon 'AutoAdminLogon'
$defaultPassword = RegValue $winlogon 'DefaultPassword'

# The built-in Guest account always has RID 501, whatever it has been renamed to.
$guest = Probe { (Get-LocalUser -ErrorAction Stop | Where-Object { $_.SID.Value -like 'S-1-5-21-*-501' } | Select-Object -First 1).Enabled }

$smartScreen = RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System' 'EnableSmartScreen'
if ($smartScreen -eq $null) { $smartScreen = RegValue 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer' 'SmartScreenEnabled' }
$smartScreenOn = if ($smartScreen -eq $null) { $null } elseif ($smartScreen -is [string]) { $smartScreen -ne 'Off' } else { [int]$smartScreen -ne 0 }

$osName = if ($cv -ne $null) { [string]$cv.ProductName } else { $null }
# ProductName still says "Windows 10" on Windows 11; the build number is authoritative.
if ($osName -ne $null -and [int]$cv.CurrentBuild -ge 22000) { $osName = $osName -replace 'Windows 10', 'Windows 11' }

[pscustomobject]@{
  osName = $osName
  osBuild = if ($cv -ne $null) { "$($cv.DisplayVersion) (build $($cv.CurrentBuild).$($cv.UBR))".Trim() } else { $null }
  isAdmin = $isAdmin
  defenderAntivirusEnabled = if ($mp) { [bool]$mp.AntivirusEnabled } else { $null }
  defenderRealtimeEnabled = if ($mp) { [bool]$mp.RealTimeProtectionEnabled } else { $null }
  defenderTamperProtected = if ($mp -and $mp.IsTamperProtected -ne $null) { [bool]$mp.IsTamperProtected } else { $null }
  defenderSignatureAgeDays = if ($mp -and $mp.AntivirusSignatureAge -ne $null) { [int]$mp.AntivirusSignatureAge } else { $null }
  antivirusProducts = @($av)
  firewallProfiles = @($fw)
  bitlockerProtection = $bitlocker
  uacEnabled = if ($enableLua -ne $null) { [int]$enableLua -ne 0 } else { $null }
  uacConsentPromptAdmin = if ($consentPrompt -ne $null) { [int]$consentPrompt } else { $null }
  secureBootEnabled = $secureBoot
  daysSinceLastUpdate = $daysSinceUpdate
  smb1Enabled = $smb1
  rdpEnabled = if ($denyTs -ne $null) { [int]$denyTs -eq 0 } else { $null }
  rdpNlaRequired = if ($nla -ne $null) { [int]$nla -eq 1 } else { $null }
  autoLogonWithStoredPassword = if ($autoAdmin -ne $null) { ([string]$autoAdmin -eq '1') -and ($defaultPassword -ne $null) -and ([string]$defaultPassword -ne '') } else { $false }
  guestAccountEnabled = if ($guest -ne $null) { [bool]$guest } else { $null }
  smartscreenEnabled = $smartScreenOn
} | ConvertTo-Json -Depth 4 -Compress
"#;

#[cfg(test)]
mod tests {
    use super::*;

    fn find<'a>(report: &'a SecurityReport, id: &str) -> &'a SecurityCheck {
        report.checks.iter().find(|c| c.id == id).expect("check exists")
    }

    #[test]
    fn unreadable_facts_are_unknown_and_excluded_from_score() {
        let report = evaluate(&RawPosture::default());
        assert!(report.checks.iter().all(|c| c.status == CheckStatus::Unknown));
        assert_eq!(report.score, None);
    }

    #[test]
    fn healthy_machine_scores_100() {
        let raw = RawPosture {
            defender_antivirus_enabled: Some(true),
            defender_realtime_enabled: Some(true),
            defender_tamper_protected: Some(true),
            defender_signature_age_days: Some(0),
            firewall_profiles: ["Domain", "Private", "Public"]
                .iter()
                .map(|n| FirewallProfile { name: n.to_string(), enabled: true })
                .collect(),
            bitlocker_protection: Some(1),
            uac_enabled: Some(true),
            uac_consent_prompt_admin: Some(5),
            secure_boot_enabled: Some(true),
            days_since_last_update: Some(5),
            smb1_enabled: Some(false),
            rdp_enabled: Some(false),
            auto_logon_with_stored_password: Some(false),
            guest_account_enabled: Some(false),
            smartscreen_enabled: Some(true),
            ..Default::default()
        };
        let report = evaluate(&raw);
        assert!(report.checks.iter().all(|c| c.status == CheckStatus::Pass), "{:?}", report.checks);
        assert!(report.checks.iter().all(|c| c.remediation.is_none()));
        assert_eq!(report.score, Some(100));
    }

    #[test]
    fn third_party_antivirus_covers_passive_defender() {
        let raw = RawPosture {
            defender_realtime_enabled: Some(false),
            antivirus_products: vec![
                AntivirusProduct { name: "Windows Defender".into(), enabled: false, up_to_date: true },
                AntivirusProduct { name: "ESET Security".into(), enabled: true, up_to_date: true },
            ],
            ..Default::default()
        };
        let report = evaluate(&raw);
        assert_eq!(find(&report, "antivirus").status, CheckStatus::Pass);
        assert_eq!(find(&report, "av-signatures").status, CheckStatus::Pass);
        assert_eq!(find(&report, "tamper-protection").status, CheckStatus::Pass);
    }

    #[test]
    fn no_realtime_protection_fails_with_remediation() {
        let raw = RawPosture { defender_realtime_enabled: Some(false), ..Default::default() };
        let check = evaluate(&raw).checks.into_iter().find(|c| c.id == "antivirus").unwrap();
        assert_eq!(check.status, CheckStatus::Fail);
        assert!(check.remediation.is_some());
    }

    #[test]
    fn public_firewall_off_is_a_failure_but_private_only_is_a_warning() {
        let profiles = |public: bool, private: bool| {
            vec![
                FirewallProfile { name: "Domain".into(), enabled: true },
                FirewallProfile { name: "Private".into(), enabled: private },
                FirewallProfile { name: "Public".into(), enabled: public },
            ]
        };
        let public_off = evaluate(&RawPosture { firewall_profiles: profiles(false, true), ..Default::default() });
        let private_off = evaluate(&RawPosture { firewall_profiles: profiles(true, false), ..Default::default() });
        assert_eq!(find(&public_off, "firewall").status, CheckStatus::Fail);
        assert_eq!(find(&private_off, "firewall").status, CheckStatus::Warn);
    }

    #[test]
    fn score_gives_half_credit_for_warnings() {
        let mk = |status| SecurityCheck {
            id: "x".into(),
            category: "c".into(),
            title: "t".into(),
            status,
            detail: String::new(),
            remediation: None,
            weight: 1,
        };
        assert_eq!(score(&[mk(CheckStatus::Pass), mk(CheckStatus::Fail)]), Some(50));
        assert_eq!(score(&[mk(CheckStatus::Warn)]), Some(50));
        assert_eq!(score(&[mk(CheckStatus::Pass), mk(CheckStatus::Unknown)]), Some(100));
    }

    #[test]
    fn parses_probe_json_with_missing_and_null_fields() {
        let json = r#"{"osName":"Windows 11 Pro","isAdmin":false,"defenderRealtimeEnabled":true,
            "antivirusProducts":[{"name":"Windows Defender","enabled":true,"upToDate":true}],
            "firewallProfiles":[{"name":"Public","enabled":true}],"bitlockerProtection":null}"#;
        let raw = parse_raw_posture(json).unwrap();
        assert_eq!(raw.os_name.as_deref(), Some("Windows 11 Pro"));
        assert_eq!(raw.defender_realtime_enabled, Some(true));
        assert_eq!(raw.antivirus_products.len(), 1);
        assert_eq!(raw.bitlocker_protection, None);
        assert_eq!(raw.smb1_enabled, None);
    }

    #[test]
    fn accepts_collapsed_single_object_and_null_lists() {
        let json = r#"{"firewallProfiles":{"name":"Public","enabled":false},"antivirusProducts":null}"#;
        let raw = parse_raw_posture(json).unwrap();
        assert_eq!(raw.firewall_profiles.len(), 1);
        assert!(raw.antivirus_products.is_empty());
    }

    #[test]
    fn unsupported_os_reports_cleanly() {
        if std::env::consts::OS != "windows" {
            let report = run_security_checks();
            assert!(!report.supported);
            assert!(report.checks.is_empty());
        }
    }
}
