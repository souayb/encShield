//! Investigate and neutralize a suspicious program: where it came from
//! (Mark-of-the-Web download URL, parent process, publisher), how it keeps
//! itself running (startup entries, scheduled tasks, services), and actions
//! to stop it, have Microsoft Defender scan it, block its network access,
//! and move it into a reversible quarantine. On macOS the provenance comes
//! from the quarantine / "where from" attributes and `codesign`
//! (`crate::macos::provenance`); stop and quarantine work the same way.
//!
//! Every destructive action re-validates the path on the Rust side. System
//! folders and this app itself are always refused, and quarantine is a move
//! (never a delete) until the user explicitly deletes the quarantined copy.

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use sysinfo::{Pid, ProcessesToUpdate, System, UpdateKind};

use crate::powershell;
use crate::security::one_or_many;
use crate::startup::{self, StartupEntry};

#[derive(Debug, Serialize, Deserialize, Clone, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct ScheduledTaskRef {
    pub path: String,
    pub name: String,
    pub state: String,
    pub command: String,
}

#[derive(Debug, Serialize, Deserialize, Clone, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct ServiceRef {
    pub name: String,
    pub display_name: String,
    pub state: String,
    pub start_mode: String,
    pub path_name: String,
}

#[derive(Debug, Serialize, Deserialize, Clone, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct InstalledProgram {
    pub name: String,
    pub publisher: String,
    pub install_location: String,
}

/// Facts gathered by the PowerShell probe (Windows) or `macos::provenance`.
#[derive(Debug, Serialize, Deserialize, Clone, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct FileFacts {
    pub exists: bool,
    pub size_bytes: u64,
    pub created_utc: Option<String>,
    pub modified_utc: Option<String>,
    pub sha256: Option<String>,
    pub signature_status: Option<String>,
    pub signer: Option<String>,
    pub product_name: Option<String>,
    pub company_name: Option<String>,
    pub file_description: Option<String>,
    /// Mark-of-the-Web zone: 3 = Internet, 4 = Restricted.
    pub zone_id: Option<i64>,
    pub referrer_url: Option<String>,
    pub host_url: Option<String>,
    /// macOS: the app that downloaded the file (from its quarantine attribute).
    pub download_agent: Option<String>,
    #[serde(deserialize_with = "one_or_many")]
    pub scheduled_tasks: Vec<ScheduledTaskRef>,
    #[serde(deserialize_with = "one_or_many")]
    pub services: Vec<ServiceRef>,
    pub installed_program: Option<InstalledProgram>,
}

#[derive(Debug, Serialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct RunningInstance {
    pub pid: u32,
    pub command_line: String,
    pub started_at_ms: u64,
    pub parent_pid: Option<u32>,
    pub parent_name: Option<String>,
    pub parent_exe: Option<String>,
}

#[derive(Debug, Serialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct Investigation {
    pub path: String,
    pub file: FileFacts,
    pub instances: Vec<RunningInstance>,
    pub startup_entries: Vec<StartupEntry>,
    /// Why destructive actions are refused for this path, if they are.
    pub protected_reason: Option<String>,
    pub is_admin: bool,
    /// Human-readable leads about where the program came from.
    pub origin_summary: Vec<String>,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct QuarantineItem {
    pub id: String,
    pub original_path: String,
    pub file_name: String,
    pub size_bytes: u64,
    pub sha256: Option<String>,
    pub quarantined_at_ms: u64,
}

#[derive(Debug, Serialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct ScanResult {
    pub threat_found: bool,
    pub message: String,
}

const PROBE_TIMEOUT: Duration = Duration::from_secs(60);
const DEFENDER_TIMEOUT: Duration = Duration::from_secs(300);

pub fn investigate(path: &str) -> Result<Investigation, String> {
    let path_buf = PathBuf::from(path);
    if !path_buf.is_absolute() {
        return Err("Expected a full path to an executable".into());
    }

    let file = if std::env::consts::OS == "windows" {
        let output =
            powershell::run_script(INVESTIGATE_SCRIPT, &[("ENC_PATH", path)], PROBE_TIMEOUT)?;
        parse_file_facts(&output)?
    } else if std::env::consts::OS == "macos" {
        crate::macos::provenance::file_facts(&path_buf)
    } else {
        FileFacts {
            exists: path_buf.exists(),
            ..Default::default()
        }
    };

    let (startup_entries, is_admin) = match startup::list_startup_entries() {
        Ok(report) => {
            let entries = report
                .entries
                .into_iter()
                .filter(|e| command_references(&e.command, path))
                .collect();
            (entries, report.is_admin)
        }
        Err(_) => (vec![], false),
    };

    let instances = running_instances(&path_buf);
    let origin_summary = origin_summary(&file, &instances);
    Ok(Investigation {
        path: path.to_string(),
        protected_reason: protected_reason(&path_buf).err(),
        file,
        instances,
        startup_entries,
        is_admin,
        origin_summary,
    })
}

pub fn parse_file_facts(json: &str) -> Result<FileFacts, String> {
    serde_json::from_str(json).map_err(|e| format!("Could not parse file investigation: {e}"))
}

/// Case-insensitive, quote-tolerant check that a command line launches `exe`.
pub fn command_references(command: &str, exe: &str) -> bool {
    let normalize = |s: &str| s.to_lowercase().replace('/', "\\");
    !exe.is_empty() && normalize(command).contains(&normalize(exe))
}

/// Plain-language leads, most telling first.
pub fn origin_summary(file: &FileFacts, instances: &[RunningInstance]) -> Vec<String> {
    let mut leads = Vec::new();
    if let Some(host) = &file.host_url {
        leads.push(format!("Downloaded from {}", redact_url(host)));
    }
    if let Some(referrer) = &file.referrer_url {
        leads.push(format!(
            "The download was started from the page {}",
            redact_url(referrer)
        ));
    }
    if let Some(agent) = &file.download_agent {
        leads.push(format!("Downloaded by {agent}"));
    }
    if file.zone_id.is_some() && file.host_url.is_none() {
        leads.push(
            "The system marked this file as coming from the internet, but recorded no URL".into(),
        );
    }
    if let Some(program) = &file.installed_program {
        let by = if program.publisher.is_empty() {
            String::new()
        } else {
            format!(" by {}", program.publisher)
        };
        leads.push(format!(
            "Part of the installed program \"{}\"{by}",
            program.name
        ));
    }
    let mut parents: Vec<&str> = instances
        .iter()
        .filter_map(|i| i.parent_name.as_deref())
        .collect();
    parents.sort_unstable();
    parents.dedup();
    if !parents.is_empty() {
        leads.push(format!("Currently launched by {}", parents.join(", ")));
    }
    for task in &file.scheduled_tasks {
        leads.push(format!(
            "Started by the scheduled task {}{}",
            task.path, task.name
        ));
    }
    for service in &file.services {
        leads.push(format!(
            "Runs as the Windows service \"{}\"",
            service.display_name
        ));
    }
    match (&file.signature_status, &file.signer) {
        (Some(status), Some(signer)) if status == "Valid" => {
            leads.push(format!("Digitally signed by {signer}"))
        }
        (Some(status), _) if status == "NotSigned" => {
            leads.push("Not digitally signed: the publisher can't be verified".into())
        }
        (Some(status), _) if status == "AdHoc" => leads.push(
            "Signed ad hoc, with no publisher identity: the publisher can't be verified".into(),
        ),
        (Some(status), _) if status == "Unknown" => {}
        (Some(status), _) => leads.push(format!("Signature problem: {status}")),
        _ => {}
    }
    if leads.is_empty() {
        leads.push("No download record, installer or launcher found. It may have been copied, extracted from an archive, or created by another program".into());
    }
    leads
}

/// Keeps scheme, host and path but drops the query string and fragment,
/// which often carry access tokens (SharePoint, signed S3 links, ...).
pub fn redact_url(url: &str) -> String {
    match url.find(['?', '#']) {
        Some(index) => format!("{}?…", &url[..index]),
        None => url.to_string(),
    }
}

/// Paths the app will never stop, quarantine or block.
pub fn protected_reason(path: &Path) -> Result<(), String> {
    let normalize = |p: &Path| p.to_string_lossy().to_lowercase().replace('/', "\\");
    let lower = normalize(path);
    if let Some(windir) = std::env::var_os("SystemRoot") {
        let windir = windir.to_string_lossy().to_lowercase();
        if lower.starts_with(&format!("{}\\", windir.trim_end_matches('\\'))) {
            return Err("This is a Windows system file. Removing it could break Windows; use a Defender scan instead.".into());
        }
    }
    if cfg!(unix) {
        // Compared case-insensitively: macOS volumes usually are, and on Linux
        // erring towards "protected" is the safe direction.
        let system = [
            "/bin/",
            "/sbin/",
            "/usr/bin/",
            "/usr/sbin/",
            "/usr/lib/",
            "/usr/libexec/",
            "/lib/",
            "/lib64/",
            "/system/",
            "/library/apple/",
        ];
        if system
            .iter()
            .any(|dir| lower.starts_with(&dir.replace('/', "\\")))
        {
            return Err(
                "This is an operating system file. Removing it could break the system.".into(),
            );
        }
    }
    if let Ok(own) = std::env::current_exe() {
        if normalize(&own) == lower {
            return Err("This is EncShield itself".into());
        }
    }
    Ok(())
}

fn running_instances(exe: &Path) -> Vec<RunningInstance> {
    let mut sys = System::new();
    sys.refresh_processes_specifics(
        ProcessesToUpdate::All,
        true,
        sysinfo::ProcessRefreshKind::new()
            .with_exe(UpdateKind::Always)
            .with_cmd(UpdateKind::Always),
    );
    sys.processes()
        .values()
        .filter(|p| p.exe().is_some_and(|e| same_path(e, exe)))
        .map(|p| {
            let parent = p.parent().and_then(|ppid| sys.process(ppid));
            RunningInstance {
                pid: p.pid().as_u32(),
                command_line: p
                    .cmd()
                    .iter()
                    .map(|a| a.to_string_lossy())
                    .collect::<Vec<_>>()
                    .join(" "),
                started_at_ms: p.start_time() * 1000,
                parent_pid: p.parent().map(|pp| pp.as_u32()),
                parent_name: parent.map(|pp| pp.name().to_string_lossy().to_string()),
                parent_exe: parent
                    .and_then(|pp| pp.exe())
                    .map(|e| e.to_string_lossy().to_string()),
            }
        })
        .collect()
}

fn same_path(a: &Path, b: &Path) -> bool {
    a.to_string_lossy()
        .eq_ignore_ascii_case(&b.to_string_lossy())
}

/// Ends every running process whose executable is `path`.
pub fn stop_program(path: &str) -> Result<usize, String> {
    let exe = PathBuf::from(path);
    protected_reason(&exe)?;
    let mut sys = System::new();
    sys.refresh_processes_specifics(
        ProcessesToUpdate::All,
        true,
        sysinfo::ProcessRefreshKind::new().with_exe(UpdateKind::Always),
    );
    let targets: Vec<Pid> = sys
        .processes()
        .values()
        .filter(|p| p.exe().is_some_and(|e| same_path(e, &exe)))
        .map(|p| p.pid())
        .collect();
    let mut stopped = 0;
    for pid in &targets {
        if sys.process(*pid).is_some_and(|p| p.kill()) {
            stopped += 1;
        }
    }
    if stopped < targets.len() {
        return Err(format!(
            "Stopped {stopped} of {} instance(s). The rest may need administrator rights.",
            targets.len()
        ));
    }
    // Give Windows a moment to release the file handle before a quarantine.
    std::thread::sleep(Duration::from_millis(300));
    Ok(stopped)
}

/// Custom Defender scan of one file. Defender remediates what it finds on its
/// own (its own quarantine), which is the safest removal for real malware.
pub fn defender_scan(path: &str) -> Result<ScanResult, String> {
    windows_only()?;
    let program_files =
        std::env::var("ProgramFiles").unwrap_or_else(|_| r"C:\Program Files".into());
    let mpcmdrun = format!(r"{program_files}\Windows Defender\MpCmdRun.exe");
    let (code, output) = powershell::run_hidden_with_code(
        &mpcmdrun,
        &["-Scan", "-ScanType", "3", "-File", path],
        &[],
        DEFENDER_TIMEOUT,
    )?;
    match code {
        0 => Ok(ScanResult { threat_found: false, message: "Microsoft Defender found no threats in this file.".into() }),
        2 => Ok(ScanResult {
            threat_found: true,
            message: "Microsoft Defender found a threat and is removing it. Check Windows Security > Protection history for details.".into(),
        }),
        _ => Err(format!(
            "Defender scan failed (exit code {code}){}",
            output.lines().rev().find(|l| !l.trim().is_empty()).map(|l| format!(": {}", l.trim())).unwrap_or_default()
        )),
    }
}

/// Adds an outbound firewall block rule for the program. Requires admin.
pub fn block_network(path: &str) -> Result<(), String> {
    windows_only()?;
    protected_reason(Path::new(path))?;
    run_action(BLOCK_SCRIPT, &[("ENC_PATH", path)])
}

/// Disables a scheduled task found by `investigate` for this program.
pub fn disable_scheduled_task(
    program_path: &str,
    task_path: &str,
    task_name: &str,
) -> Result<(), String> {
    windows_only()?;
    protected_reason(Path::new(program_path))?;
    // Only tasks that actually launch this program can be disabled from here.
    let output = powershell::run_script(
        INVESTIGATE_SCRIPT,
        &[("ENC_PATH", program_path)],
        PROBE_TIMEOUT,
    )?;
    let facts = parse_file_facts(&output)?;
    if !facts
        .scheduled_tasks
        .iter()
        .any(|t| t.path == task_path && t.name == task_name)
    {
        return Err("That scheduled task doesn't launch this program".into());
    }
    run_action(
        DISABLE_TASK_SCRIPT,
        &[("ENC_TASK_PATH", task_path), ("ENC_TASK_NAME", task_name)],
    )
}

fn windows_only() -> Result<(), String> {
    if std::env::consts::OS == "windows" {
        Ok(())
    } else {
        Err("This action uses Windows security tools and is only available on Windows".into())
    }
}

fn run_action(script: &str, env: &[(&str, &str)]) -> Result<(), String> {
    let output = powershell::run_script(script, env, PROBE_TIMEOUT)?;
    if output.trim() == "ok" {
        Ok(())
    } else if output.contains("Access is denied") || output.contains("0x80070005") {
        Err("Windows denied the change. Restart EncShield with \"Run as administrator\" and try again.".into())
    } else {
        Err(if output.is_empty() {
            "The action failed".into()
        } else {
            output
        })
    }
}

fn quarantine_dir() -> Result<PathBuf, String> {
    let base = dirs::data_local_dir().ok_or("No local app data folder")?;
    let dir = base.join("DesktopAnalyser").join("Quarantine");
    std::fs::create_dir_all(&dir)
        .map_err(|e| format!("Could not create the quarantine folder: {e}"))?;
    Ok(dir)
}

/// Stops the program and moves it into the quarantine folder under a
/// non-executable name, with a manifest so it can be restored.
pub fn quarantine(path: &str) -> Result<QuarantineItem, String> {
    let source = PathBuf::from(path);
    protected_reason(&source)?;
    let metadata =
        std::fs::symlink_metadata(&source).map_err(|e| format!("Can't read {path}: {e}"))?;
    if !metadata.is_file() {
        return Err("Only individual files can be quarantined".into());
    }
    // A running .exe is locked; stop it first. Ignore "nothing running".
    let _ = stop_program(path);

    let dir = quarantine_dir()?;
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    let file_name = source
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_default();
    let id = format!("{now_ms}-{}", sanitize(&file_name));
    let item = QuarantineItem {
        id: id.clone(),
        original_path: path.to_string(),
        file_name,
        size_bytes: metadata.len(),
        sha256: sha256_of(path),
        quarantined_at_ms: now_ms,
    };

    let target = dir.join(format!("{id}.quarantine"));
    move_file(&source, &target)
        .map_err(|e| format!("Could not move the file into quarantine: {e}"))?;
    let manifest = serde_json::to_string_pretty(&item).map_err(|e| e.to_string())?;
    if let Err(e) = std::fs::write(dir.join(format!("{id}.json")), manifest) {
        // Without a manifest it couldn't be restored; put it back.
        let _ = move_file(&target, &source);
        return Err(format!("Could not write the quarantine record: {e}"));
    }
    Ok(item)
}

pub fn list_quarantine() -> Result<Vec<QuarantineItem>, String> {
    let dir = quarantine_dir()?;
    let mut items: Vec<QuarantineItem> = std::fs::read_dir(&dir)
        .map_err(|e| e.to_string())?
        .flatten()
        .filter(|e| e.path().extension().is_some_and(|x| x == "json"))
        .filter_map(|e| std::fs::read_to_string(e.path()).ok())
        .filter_map(|text| serde_json::from_str::<QuarantineItem>(&text).ok())
        .filter(|item| dir.join(format!("{}.quarantine", item.id)).exists())
        .collect();
    items.sort_by(|a, b| b.quarantined_at_ms.cmp(&a.quarantined_at_ms));
    Ok(items)
}

fn find_item(id: &str) -> Result<(PathBuf, QuarantineItem), String> {
    // Ids are generated by `quarantine`; anything with path syntax is bogus.
    if id.is_empty() || id.contains(['/', '\\', ':']) || id.contains("..") {
        return Err("Invalid quarantine id".into());
    }
    let dir = quarantine_dir()?;
    let text = std::fs::read_to_string(dir.join(format!("{id}.json")))
        .map_err(|_| "Quarantine item not found".to_string())?;
    let item: QuarantineItem = serde_json::from_str(&text).map_err(|e| e.to_string())?;
    Ok((dir, item))
}

pub fn restore_quarantined(id: &str) -> Result<(), String> {
    let (dir, item) = find_item(id)?;
    let original = PathBuf::from(&item.original_path);
    if original.exists() {
        return Err(format!(
            "{} already exists; move it away before restoring",
            item.original_path
        ));
    }
    if let Some(parent) = original.parent() {
        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    move_file(&dir.join(format!("{id}.quarantine")), &original)
        .map_err(|e| format!("Could not restore: {e}"))?;
    let _ = std::fs::remove_file(dir.join(format!("{id}.json")));
    Ok(())
}

pub fn delete_quarantined(id: &str) -> Result<(), String> {
    let (dir, _) = find_item(id)?;
    std::fs::remove_file(dir.join(format!("{id}.quarantine")))
        .map_err(|e| format!("Could not delete: {e}"))?;
    let _ = std::fs::remove_file(dir.join(format!("{id}.json")));
    Ok(())
}

fn move_file(from: &Path, to: &Path) -> std::io::Result<()> {
    // `rename` fails across drives (e.g. a program on D:); fall back to copy + delete.
    std::fs::rename(from, to).or_else(|_| {
        std::fs::copy(from, to)?;
        std::fs::remove_file(from).inspect_err(|_| {
            let _ = std::fs::remove_file(to);
        })
    })
}

fn sanitize(name: &str) -> String {
    name.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

fn sha256_of(path: &str) -> Option<String> {
    let output = powershell::run_script(
        "(Get-FileHash -LiteralPath $env:ENC_PATH -Algorithm SHA256 -ErrorAction Stop).Hash",
        &[("ENC_PATH", path)],
        PROBE_TIMEOUT,
    )
    .ok()?;
    let hash = output.trim().to_lowercase();
    (hash.len() == 64).then_some(hash)
}

/// All values arrive through `$env:`, never string interpolation.
const INVESTIGATE_SCRIPT: &str = include_str!("../scripts/investigate.ps1");

const BLOCK_SCRIPT: &str = r#"
try {
  $name = 'EncShield block: ' + [IO.Path]::GetFileName($env:ENC_PATH)
  New-NetFirewallRule -DisplayName $name -Group 'EncShield' -Direction Outbound -Program $env:ENC_PATH -Action Block -Profile Any -ErrorAction Stop | Out-Null
  New-NetFirewallRule -DisplayName $name -Group 'EncShield' -Direction Inbound -Program $env:ENC_PATH -Action Block -Profile Any -ErrorAction Stop | Out-Null
  'ok'
} catch { $_.Exception.Message }
"#;

const DISABLE_TASK_SCRIPT: &str = r#"
try {
  Disable-ScheduledTask -TaskPath $env:ENC_TASK_PATH -TaskName $env:ENC_TASK_NAME -ErrorAction Stop | Out-Null
  'ok'
} catch { $_.Exception.Message }
"#;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_query_strings_that_may_hold_tokens() {
        assert_eq!(
            redact_url("https://x.example/dl/file.exe?token=secret&a=1"),
            "https://x.example/dl/file.exe?…"
        );
        assert_eq!(
            redact_url("https://x.example/a#frag"),
            "https://x.example/a?…"
        );
        assert_eq!(
            redact_url("https://x.example/plain"),
            "https://x.example/plain"
        );
    }

    #[test]
    fn matches_commands_regardless_of_case_quotes_and_slashes() {
        let exe = r"C:\Users\me\Downloads\updater.exe";
        assert!(command_references(
            r#""C:\USERS\me\downloads\Updater.exe" /silent"#,
            exe
        ));
        assert!(command_references("c:/users/me/downloads/updater.exe", exe));
        assert!(!command_references(r"C:\Program Files\App\app.exe", exe));
        assert!(!command_references("anything", ""));
    }

    #[test]
    fn origin_summary_leads_with_download_source() {
        let file = FileFacts {
            exists: true,
            zone_id: Some(3),
            host_url: Some("https://files.example/payload.exe?sig=abc".into()),
            referrer_url: Some("https://forum.example/thread".into()),
            signature_status: Some("NotSigned".into()),
            ..Default::default()
        };
        let instance = RunningInstance {
            pid: 10,
            command_line: String::new(),
            started_at_ms: 0,
            parent_pid: Some(4),
            parent_name: Some("explorer.exe".into()),
            parent_exe: None,
        };
        let leads = origin_summary(&file, &[instance]);
        assert_eq!(
            leads[0],
            "Downloaded from https://files.example/payload.exe?…"
        );
        assert!(leads[1].contains("forum.example/thread"));
        assert!(leads.iter().any(|l| l.contains("explorer.exe")));
        assert!(leads.iter().any(|l| l.starts_with("Not digitally signed")));
    }

    #[test]
    fn origin_summary_says_so_when_nothing_is_known() {
        let leads = origin_summary(&FileFacts::default(), &[]);
        assert_eq!(leads.len(), 1);
        assert!(leads[0].starts_with("No download record"));
    }

    #[test]
    fn parses_probe_output_with_collapsed_lists() {
        let json = r#"{"exists":true,"sizeBytes":1024,"zoneId":3,"hostUrl":"https://a/b",
            "scheduledTasks":{"path":"\\","name":"Updater","state":"Ready","command":"c:\\x.exe"},"services":[]}"#;
        let facts = parse_file_facts(json).unwrap();
        assert_eq!(facts.scheduled_tasks.len(), 1);
        assert_eq!(facts.zone_id, Some(3));
        assert!(facts.installed_program.is_none());
    }

    #[test]
    fn refuses_bogus_quarantine_ids() {
        for id in ["", "..\\..\\x", "a/b", "C:x"] {
            assert!(find_item(id).is_err(), "{id}");
        }
    }

    #[test]
    fn refuses_windows_system_files() {
        if let Some(windir) = std::env::var_os("SystemRoot") {
            let path = PathBuf::from(windir).join("System32").join("cmd.exe");
            assert!(protected_reason(&path).is_err());
        }
        assert!(protected_reason(&std::env::current_exe().unwrap()).is_err());
    }

    #[test]
    fn refuses_unix_system_files() {
        if cfg!(unix) {
            assert!(protected_reason(Path::new("/usr/bin/ssh")).is_err());
            assert!(protected_reason(Path::new(
                "/System/Library/CoreServices/Finder.app/Contents/MacOS/Finder"
            ))
            .is_err());
            assert!(protected_reason(Path::new("/tmp/payload")).is_ok());
            assert!(protected_reason(Path::new("/usr/local/bin/tool")).is_ok());
        }
    }

    #[test]
    fn quarantine_round_trip_restores_the_original_file() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("sample.bin");
        std::fs::write(&file, b"not really malware").unwrap();
        let path = file.to_string_lossy().to_string();

        let item = quarantine(&path).unwrap();
        assert!(!file.exists(), "original should be moved away");
        assert!(list_quarantine().unwrap().iter().any(|i| i.id == item.id));

        restore_quarantined(&item.id).unwrap();
        assert_eq!(std::fs::read(&file).unwrap(), b"not really malware");
        assert!(!list_quarantine().unwrap().iter().any(|i| i.id == item.id));
    }
}
