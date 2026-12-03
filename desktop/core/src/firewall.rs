//! Firewall rules: read the rules the OS firewall is enforcing, point out the ones that
//! weaken it, and add or remove rules.
//!
//! - **macOS**: the Application Firewall (`socketfilterfw`). Its rules are per program and
//!   inbound only: allow or block incoming connections. Reading needs no rights; changes
//!   go through the standard administrator password prompt.
//! - **Windows**: Windows Defender Firewall (`Get-NetFirewallRule` and its filters). Rules
//!   can match a program, ports, protocol and remote addresses, in both directions. If
//!   the app isn't running as administrator, a change asks for elevation (UAC).
//! - **Linux**: `ufw`. Reading and changing its rules both need root, so the rules are
//!   loaded only when asked (one `pkexec` prompt).
//!
//! Like the rest of the core this compiles everywhere and picks the backend at runtime;
//! parsers and checks are tested on any host. Values are validated strictly before they
//! reach a command, and never pass through a shell unquoted.

use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

const TIMEOUT: Duration = Duration::from_secs(60);
/// Long enough for a person to read and answer an administrator prompt.
const PROMPT_TIMEOUT: Duration = Duration::from_secs(300);
const MAC_FW: &str = "/usr/libexec/ApplicationFirewall/socketfilterfw";

#[derive(Debug, Serialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    Info,
    Warn,
    Risk,
}

#[derive(Debug, Serialize, Clone, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Finding {
    pub level: Level,
    pub message: String,
}

fn finding(level: Level, message: impl Into<String>) -> Finding {
    Finding {
        level,
        message: message.into(),
    }
}

/// One firewall-wide setting (on/off, stealth mode, default policy...).
#[derive(Debug, Serialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct FwSetting {
    pub id: String,
    pub label: String,
    pub value: String,
    /// None when the setting is fine.
    pub level: Option<Level>,
    pub hint: Option<String>,
    /// `fix_setting(id)` can turn this on.
    pub fixable: bool,
}

#[derive(Debug, Serialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct FwRule {
    /// What `remove_rule` takes: the program path (macOS), rule name (Windows), rule text (ufw).
    pub id: String,
    pub name: String,
    /// `in` or `out`.
    pub direction: String,
    /// `allow` or `block`.
    pub action: String,
    pub enabled: bool,
    pub program: Option<String>,
    pub protocol: Option<String>,
    pub ports: Option<String>,
    pub remote: Option<String>,
    pub profiles: Option<String>,
    /// `system` (shipped with the OS or an app installer), `user`, or `encshield` (added here).
    pub origin: String,
    pub findings: Vec<Finding>,
}

#[derive(Debug, Serialize, Clone, Default)]
#[serde(rename_all = "camelCase")]
pub struct Capabilities {
    pub by_program: bool,
    pub by_port: bool,
    pub outbound: bool,
    pub remote: bool,
    pub program_required: bool,
}

#[derive(Debug, Serialize, Clone, Default)]
#[serde(rename_all = "camelCase")]
pub struct FirewallReport {
    pub os: String,
    pub backend: String,
    pub available: bool,
    pub enabled: Option<bool>,
    pub settings: Vec<FwSetting>,
    pub rules: Vec<FwRule>,
    /// False on Linux until the rules are read with root (`report(true)`).
    pub rules_loaded: bool,
    pub read_needs_admin: bool,
    pub can_edit: bool,
    pub capabilities: Capabilities,
    pub note: Option<String>,
    pub error: Option<String>,
}

#[derive(Debug, Deserialize, Clone, Default)]
#[serde(rename_all = "camelCase")]
pub struct NewRule {
    pub name: String,
    /// `in` or `out`.
    pub direction: String,
    /// `allow` or `block`.
    pub action: String,
    pub program: Option<String>,
    /// `tcp`, `udp` or `any`.
    pub protocol: Option<String>,
    pub port: Option<String>,
    pub remote: Option<String>,
}

pub fn report(elevated: bool) -> FirewallReport {
    match std::env::consts::OS {
        "macos" => mac_report(),
        "windows" => win_report(),
        "linux" => linux_report(elevated),
        os => FirewallReport {
            os: os.into(),
            note: Some("Firewall rules can be checked on macOS, Windows and Linux (ufw).".into()),
            ..Default::default()
        },
    }
}

pub fn add_rule(rule: &NewRule) -> Result<(), String> {
    let rule = validate(rule)?;
    match std::env::consts::OS {
        "macos" => mac_add(&rule),
        "windows" => win_add(&rule),
        "linux" => linux_add(&rule),
        _ => Err("Not supported on this system".into()),
    }
}

pub fn remove_rule(id: &str) -> Result<(), String> {
    if id.is_empty() || id.chars().any(char::is_control) {
        return Err("Invalid rule".into());
    }
    match std::env::consts::OS {
        "macos" => mac_remove(id),
        "windows" => win_remove(id),
        "linux" => linux_remove(id),
        _ => Err("Not supported on this system".into()),
    }
}

/// Turns on a setting the report marked `fixable` (the firewall itself, macOS stealth mode).
pub fn fix_setting(id: &str) -> Result<(), String> {
    match (std::env::consts::OS, id) {
        ("macos", "firewall") => mac_admin(
            &format!("{} --setglobalstate on", sh_quote(MAC_FW)),
            "turn on the firewall",
        ),
        ("macos", "stealth") => mac_admin(
            &format!("{} --setstealthmode on", sh_quote(MAC_FW)),
            "turn on firewall stealth mode",
        ),
        ("windows", "firewall") => {
            win_admin("Set-NetFirewallProfile -All -Enabled True -ErrorAction Stop")
        }
        ("linux", "firewall") => {
            let ufw = ufw_path().ok_or("ufw isn't installed")?;
            pkexec(&[ufw, "--force", "enable"]).map(|_| ())
        }
        _ => Err("That setting can't be changed from here".into()),
    }
}

// ---------- shared checks ----------

/// Folders programs shouldn't run from, let alone accept connections from.
fn in_risky_folder(path: &str) -> bool {
    let p = path.replace('\\', "/").to_lowercase();
    [
        "/tmp/",
        "/private/tmp/",
        "/private/var/folders/",
        "/var/tmp/",
        "/downloads/",
        "/users/shared/",
        "/users/public/",
        "/appdata/local/temp/",
        "/windows/temp/",
        "/dev/shm/",
    ]
    .iter()
    .any(|d| p.contains(d))
}

/// Services that are a common way in when open to everyone.
fn risky_port_name(port: u16) -> Option<&'static str> {
    Some(match port {
        21 => "FTP",
        22 => "SSH",
        23 => "Telnet",
        135 => "Windows RPC",
        139 | 445 => "Windows file sharing (SMB)",
        1433 => "SQL Server",
        3306 => "MySQL",
        3389 => "Remote Desktop",
        5432 => "PostgreSQL",
        5900 => "VNC screen sharing",
        5985 | 5986 => "PowerShell remoting (WinRM)",
        6379 => "Redis",
        27017 => "MongoDB",
        _ => return None,
    })
}

/// Risky services named by a port list like `22,80,5900-5910`.
fn risky_ports(list: &str) -> Vec<String> {
    let mut out = Vec::new();
    for part in list.split(',').map(str::trim) {
        let (a, b) = part.split_once('-').unwrap_or((part, part));
        let (Ok(a), Ok(b)) = (a.trim().parse::<u16>(), b.trim().parse::<u16>()) else {
            continue;
        };
        for port in a..=b.min(a.saturating_add(2000)) {
            if let Some(name) = risky_port_name(port) {
                let label = format!("{name} ({port})");
                if !out.contains(&label) {
                    out.push(label);
                }
            }
        }
    }
    out
}

fn is_any(v: &str) -> bool {
    let v = v.trim().to_lowercase();
    v.is_empty() || v == "any" || v == "anywhere" || v == "anywhere (v6)" || v == "*"
}

// ---------- validation ----------

struct Valid {
    name: String,
    inbound: bool,
    allow: bool,
    program: Option<String>,
    protocol: Option<&'static str>,
    ports: Vec<String>,
    remote: Vec<String>,
}

fn validate(r: &NewRule) -> Result<Valid, String> {
    let name = r.name.trim().to_string();
    if name.is_empty() || name.chars().count() > 80 || name.chars().any(char::is_control) {
        return Err("Give the rule a name of up to 80 characters".into());
    }
    let inbound = match r.direction.as_str() {
        "in" => true,
        "out" => false,
        _ => return Err("Direction must be in or out".into()),
    };
    let allow = match r.action.as_str() {
        "allow" => true,
        "block" => false,
        _ => return Err("Action must be allow or block".into()),
    };
    let program = match r
        .program
        .as_deref()
        .map(str::trim)
        .filter(|p| !p.is_empty())
    {
        None => None,
        Some(p) => {
            if p.chars().any(char::is_control) || !Path::new(p).is_absolute() {
                return Err("The program must be a full path".into());
            }
            if !Path::new(p).exists() {
                return Err(format!("{p} doesn't exist"));
            }
            Some(p.to_string())
        }
    };
    let protocol = match r
        .protocol
        .as_deref()
        .map(|p| p.trim().to_lowercase())
        .as_deref()
    {
        None | Some("") | Some("any") => None,
        Some("tcp") => Some("tcp"),
        Some("udp") => Some("udp"),
        Some(_) => return Err("Protocol must be TCP, UDP or any".into()),
    };
    let ports = match r
        .port
        .as_deref()
        .map(str::trim)
        .filter(|p| !p.is_empty() && !is_any(p))
    {
        None => Vec::new(),
        Some(p) => parse_ports(p)?,
    };
    if !ports.is_empty() && protocol.is_none() {
        return Err("Choose TCP or UDP when giving a port".into());
    }
    let remote = match r
        .remote
        .as_deref()
        .map(str::trim)
        .filter(|p| !p.is_empty() && !is_any(p))
    {
        None => Vec::new(),
        Some(list) => list
            .split(',')
            .map(|a| parse_address(a.trim()))
            .collect::<Result<_, _>>()?,
    };
    Ok(Valid {
        name,
        inbound,
        allow,
        program,
        protocol,
        ports,
        remote,
    })
}

/// `22`, `8000-8080`, `22,443` → validated parts.
fn parse_ports(list: &str) -> Result<Vec<String>, String> {
    let bad = || format!("\"{list}\" isn't a port list (like 22, 443 or 8000-8080)");
    let mut out = Vec::new();
    for part in list.split(',').map(str::trim) {
        let (a, b) = part.split_once('-').unwrap_or((part, part));
        let a: u16 = a.trim().parse().map_err(|_| bad())?;
        let b: u16 = b.trim().parse().map_err(|_| bad())?;
        if a == 0 || b < a {
            return Err(bad());
        }
        out.push(if a == b {
            a.to_string()
        } else {
            format!("{a}-{b}")
        });
    }
    if out.is_empty() || out.len() > 20 {
        return Err(bad());
    }
    Ok(out)
}

/// An IP address or network (`10.0.0.0/8`, `fe80::/10`).
fn parse_address(a: &str) -> Result<String, String> {
    let bad = || format!("\"{a}\" isn't an IP address or network (like 192.168.1.0/24)");
    let (ip, prefix) = a
        .split_once('/')
        .map(|(i, p)| (i, Some(p)))
        .unwrap_or((a, None));
    let ip: std::net::IpAddr = ip.parse().map_err(|_| bad())?;
    if let Some(p) = prefix {
        let p: u8 = p.parse().map_err(|_| bad())?;
        if p > if ip.is_ipv4() { 32 } else { 128 } {
            return Err(bad());
        }
        return Ok(format!("{ip}/{p}"));
    }
    Ok(ip.to_string())
}

// ---------- macOS ----------

/// `socketfilterfw --listapps`: `N : /path ` followed by `(Allow incoming connections)`.
pub fn parse_listapps(text: &str) -> Vec<(String, bool)> {
    let mut out: Vec<(String, bool)> = Vec::new();
    let mut pending: Option<String> = None;
    for line in text.lines() {
        let t = line.trim();
        if let Some((n, path)) = t.split_once(" : ") {
            if n.trim().chars().all(|c| c.is_ascii_digit()) && !n.trim().is_empty() {
                pending = Some(path.trim().to_string());
                continue;
            }
        }
        if let Some(path) = pending.take() {
            let l = t.to_lowercase();
            if l.contains("allow incoming") {
                out.push((path, true));
            } else if l.contains("block incoming") {
                out.push((path, false));
            } else {
                pending = Some(path);
            }
        }
    }
    out
}

fn mac_origin(path: &str) -> &'static str {
    let system = [
        "/System/",
        "/usr/libexec/",
        "/usr/sbin/",
        "/usr/bin/",
        "/sbin/",
        "/Library/Apple/",
    ]
    .iter()
    .any(|p| path.starts_with(p));
    if system {
        "system"
    } else {
        "user"
    }
}

/// Findings for one macOS app rule. `signature` is `NotSigned`, `AdHoc`, `Valid`...
pub fn mac_rule_findings(path: &str, allow: bool, exists: bool, signature: &str) -> Vec<Finding> {
    let mut f = Vec::new();
    if !exists {
        f.push(finding(
            Level::Warn,
            "The program is no longer on disk; this rule is left over and can be removed.",
        ));
        return f;
    }
    if !allow {
        return f;
    }
    if in_risky_folder(path) {
        f.push(finding(Level::Risk, "Runs from a temporary, shared or downloads folder, yet may accept connections from other machines."));
    }
    match signature {
        "NotSigned" => f.push(finding(Level::Warn, "Not code-signed: nobody vouches for this program, and it may accept incoming connections.")),
        "AdHoc" => f.push(finding(Level::Info, "Signed without a developer identity (normal for local builds and Homebrew tools).")),
        _ => {}
    }
    f
}

fn mac_text(args: &[&str]) -> String {
    crate::macos::run(MAC_FW, args, TIMEOUT)
        .map(|o| o.stdout)
        .unwrap_or_default()
}

fn mac_signature(path: &str) -> String {
    match crate::macos::run(
        "/usr/bin/codesign",
        &["-dv", "--verbose=2", path],
        crate::macos::PROBE_TIMEOUT,
    ) {
        Ok(out) => crate::macos::parse_codesign_details(&out.stderr)
            .0
            .to_string(),
        Err(_) => "Unknown".into(),
    }
}

/// The global settings, from the `--get…` outputs.
pub fn mac_settings(
    state: &str,
    stealth: &str,
    blockall: &str,
    signed: &str,
) -> (Option<bool>, Vec<FwSetting>) {
    let enabled = crate::macos::security::parse_firewall(state);
    let mut s = vec![FwSetting {
        id: "firewall".into(),
        label: "Firewall".into(),
        value: match enabled {
            Some(true) => "On",
            Some(false) => "Off",
            None => "Unknown",
        }
        .into(),
        level: (enabled == Some(false)).then_some(Level::Risk),
        hint: (enabled == Some(false)).then(|| "Off: every app can accept connections from other machines, and the rules below aren't enforced.".into()),
        fixable: enabled == Some(false),
    }];
    let stealth_on = stealth.to_lowercase().contains("is on");
    s.push(FwSetting {
        id: "stealth".into(),
        label: "Stealth mode".into(),
        value: if stealth_on { "On" } else { "Off" }.into(),
        level: (!stealth_on).then_some(Level::Warn),
        hint: (!stealth_on).then(|| "Off: this Mac answers pings and port probes, so scanners on the network can find it.".into()),
        fixable: !stealth_on,
    });
    let block_all = blockall.to_lowercase().contains("enabled") || state.contains("State = 2");
    s.push(FwSetting {
        id: "blockall".into(),
        label: "Block all incoming".into(),
        value: if block_all { "On" } else { "Off" }.into(),
        level: None,
        hint: block_all.then(|| "On: only basic services (DHCP, Bonjour, IPsec) get through; the allow rules below are ignored.".into()),
        fixable: false,
    });
    let downloaded = signed
        .lines()
        .any(|l| l.contains("downloaded signed") && l.contains("ENABLED"));
    s.push(FwSetting {
        id: "signed".into(),
        label: "Allow downloaded signed apps".into(),
        value: if downloaded { "Automatically" } else { "Ask" }.into(),
        level: downloaded.then_some(Level::Info),
        hint: downloaded.then(|| "Any signed app you download can accept incoming connections without asking. Change it in System Settings > Network > Firewall > Options.".into()),
        fixable: false,
    });
    (enabled, s)
}

fn mac_report() -> FirewallReport {
    let mut r = FirewallReport {
        os: "macos".into(),
        backend: "macOS Application Firewall".into(),
        can_edit: true,
        rules_loaded: true,
        capabilities: Capabilities { by_program: true, program_required: true, ..Default::default() },
        note: Some("macOS rules are per program and decide whether it may accept incoming connections. Outgoing traffic isn't filtered by the built-in firewall.".into()),
        ..Default::default()
    };
    if !Path::new(MAC_FW).exists() {
        r.error = Some("The firewall tool (socketfilterfw) wasn't found".into());
        return r;
    }
    r.available = true;
    let (enabled, settings) = mac_settings(
        &mac_text(&["--getglobalstate"]),
        &mac_text(&["--getstealthmode"]),
        &mac_text(&["--getblockall"]),
        &mac_text(&["--getallowsigned"]),
    );
    r.enabled = enabled;
    r.settings = settings;

    let apps = parse_listapps(&mac_text(&["--listapps"]));
    // codesign takes ~50 ms per program; check them side by side.
    let signatures: Vec<String> = std::thread::scope(|s| {
        let handles: Vec<_> = apps
            .chunks(apps.len().div_ceil(8).max(1))
            .map(|chunk| {
                s.spawn(move || {
                    chunk
                        .iter()
                        .map(|(p, allow)| {
                            if *allow && Path::new(p).exists() {
                                mac_signature(p)
                            } else {
                                String::new()
                            }
                        })
                        .collect::<Vec<_>>()
                })
            })
            .collect();
        handles
            .into_iter()
            .flat_map(|h| h.join().unwrap_or_default())
            .collect()
    });
    r.rules = apps
        .iter()
        .zip(
            signatures
                .iter()
                .map(String::as_str)
                .chain(std::iter::repeat("")),
        )
        .map(|((path, allow), sig)| FwRule {
            id: path.clone(),
            name: Path::new(path)
                .file_name()
                .map(|n| n.to_string_lossy().trim_end_matches(".app").to_string())
                .unwrap_or_else(|| path.clone()),
            direction: "in".into(),
            action: if *allow { "allow" } else { "block" }.into(),
            enabled: true,
            program: Some(path.clone()),
            protocol: None,
            ports: None,
            remote: None,
            profiles: None,
            origin: mac_origin(path).into(),
            findings: mac_rule_findings(path, *allow, Path::new(path).exists(), sig),
        })
        .collect();
    r
}

/// `'…'` for /bin/sh.
fn sh_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', r"'\''"))
}

/// Runs a shell command as root after the macOS administrator prompt.
fn mac_admin(shell: &str, purpose: &str) -> Result<(), String> {
    let esc = |s: &str| s.replace('\\', r"\\").replace('"', "\\\"");
    let script = format!("do shell script \"{}\" with prompt \"EncShield wants to {}.\" with administrator privileges", esc(shell), esc(purpose));
    let out = crate::macos::run("/usr/bin/osascript", &["-e", &script], PROMPT_TIMEOUT)?;
    match out.code {
        0 => Ok(()),
        _ if out.stderr.contains("-128") => {
            Err("Permission was declined, so nothing was changed.".into())
        }
        _ => Err(format!("The firewall change failed: {}", out.stderr.trim())),
    }
}

fn mac_add(r: &Valid) -> Result<(), String> {
    let program = r
        .program
        .as_deref()
        .ok_or("On macOS a rule is for a program: choose one")?;
    if !r.inbound {
        return Err("The macOS firewall only filters incoming connections".into());
    }
    if !r.ports.is_empty() || !r.remote.is_empty() || r.protocol.is_some() {
        return Err(
            "The macOS firewall can't limit a rule to ports or addresses; leave those empty".into(),
        );
    }
    let fw = sh_quote(MAC_FW);
    let p = sh_quote(program);
    let verb = if r.allow {
        "--unblockapp"
    } else {
        "--blockapp"
    };
    let name = Path::new(program)
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_default();
    let what = if r.allow { "allow" } else { "block" };
    mac_admin(
        &format!("{fw} --add {p} && {fw} {verb} {p}"),
        &format!("{what} incoming connections for {name}"),
    )
}

fn mac_remove(id: &str) -> Result<(), String> {
    if !parse_listapps(&mac_text(&["--listapps"]))
        .iter()
        .any(|(p, _)| p == id)
    {
        return Err("That rule is no longer in the firewall's list".into());
    }
    let name = Path::new(id)
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_default();
    mac_admin(
        &format!("{} --remove {}", sh_quote(MAC_FW), sh_quote(id)),
        &format!("remove the firewall rule for {name}"),
    )
}

// ---------- Windows ----------

#[derive(Debug, Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct WinRaw {
    #[serde(deserialize_with = "crate::security::one_or_many")]
    pub rules: Vec<WinRule>,
    #[serde(deserialize_with = "crate::security::one_or_many")]
    pub profiles: Vec<WinProfile>,
}

#[derive(Debug, Deserialize, Default, Clone)]
#[serde(rename_all = "camelCase", default)]
pub struct WinRule {
    pub id: String,
    pub name: String,
    pub group: Option<String>,
    pub enabled: bool,
    pub direction: String,
    pub action: String,
    pub profile: String,
    pub program: Option<String>,
    /// `program` with `%SystemRoot%`-style variables expanded.
    pub program_path: Option<String>,
    pub protocol: Option<String>,
    pub local_port: Option<String>,
    pub remote_port: Option<String>,
    pub remote_address: Option<String>,
}

#[derive(Debug, Deserialize, Default, Clone)]
#[serde(rename_all = "camelCase", default)]
pub struct WinProfile {
    pub name: String,
    pub enabled: bool,
    pub inbound: String,
}

/// Rules joined with their filters in one pass; asking per rule takes minutes.
const WIN_LIST_SCRIPT: &str = r#"
$app = @{}; Get-NetFirewallApplicationFilter -All | ForEach-Object { $app[$_.InstanceID] = $_.Program }
$port = @{}; Get-NetFirewallPortFilter -All | ForEach-Object { $port[$_.InstanceID] = $_ }
$addr = @{}; Get-NetFirewallAddressFilter -All | ForEach-Object { $addr[$_.InstanceID] = $_ }
$rules = foreach ($r in Get-NetFirewallRule) {
  $p = $port[$r.InstanceID]; $a = $addr[$r.InstanceID]; $prog = $app[$r.InstanceID]
  [pscustomobject]@{
    id = $r.Name; name = $r.DisplayName; group = $r.Group
    enabled = ([string]$r.Enabled -eq 'True')
    direction = [string]$r.Direction; action = [string]$r.Action; profile = [string]$r.Profile
    program = $prog
    programPath = $(if ($prog -and $prog -ne 'Any') { [Environment]::ExpandEnvironmentVariables($prog) } else { $null })
    protocol = [string]$p.Protocol
    localPort = (@($p.LocalPort) -join ',')
    remotePort = (@($p.RemotePort) -join ',')
    remoteAddress = (@($a.RemoteAddress) -join ',')
  }
}
$profiles = foreach ($f in Get-NetFirewallProfile) {
  [pscustomobject]@{ name = [string]$f.Name; enabled = ([string]$f.Enabled -eq 'True'); inbound = [string]$f.DefaultInboundAction }
}
[pscustomobject]@{ rules = @($rules); profiles = @($profiles) } | ConvertTo-Json -Depth 4 -Compress
"#;

fn win_origin(group: Option<&str>) -> &'static str {
    match group.map(str::trim) {
        Some("EncShield") => "encshield",
        None | Some("") => "user",
        Some(_) => "system",
    }
}

/// Checks one Windows rule. `exists` reports whether the program file is there.
pub fn win_rule_findings(r: &WinRule, exists: impl Fn(&str) -> bool) -> Vec<Finding> {
    let mut f = Vec::new();
    if !r.enabled
        || !r.direction.eq_ignore_ascii_case("inbound")
        || !r.action.eq_ignore_ascii_case("allow")
    {
        return f;
    }
    let program = r
        .program_path
        .as_deref()
        .or(r.program.as_deref())
        .filter(|p| !is_any(p) && !p.eq_ignore_ascii_case("system"));
    let public = r.profile.contains("Public")
        || r.profile.eq_ignore_ascii_case("any")
        || r.profile.is_empty();
    let from_anywhere = r.remote_address.as_deref().is_none_or(is_any);
    let all_ports = r.local_port.as_deref().is_none_or(is_any);
    if let Some(p) = program {
        if !exists(p) {
            f.push(finding(
                Level::Warn,
                "The program is no longer on disk; this rule is left over and can be removed.",
            ));
        }
        if in_risky_folder(p) {
            f.push(finding(
                Level::Risk,
                "Lets a program in a temporary, shared or downloads folder accept connections.",
            ));
        }
    } else if all_ports
        && from_anywhere
        && public
        && r.protocol
            .as_deref()
            .is_none_or(|p| is_any(p) || p.eq_ignore_ascii_case("tcp"))
    {
        f.push(finding(Level::Risk, "Lets any program accept connections on every port, from anywhere, including public networks."));
    }
    if from_anywhere && public {
        if let Some(ports) = r.local_port.as_deref() {
            let names = risky_ports(ports);
            if !names.is_empty() {
                f.push(finding(
                    Level::Warn,
                    format!(
                        "Opens {} to anyone, also on public networks.",
                        names.join(", ")
                    ),
                ));
            }
        }
    }
    f
}

pub fn win_rules(raw: &WinRaw, exists: impl Fn(&str) -> bool) -> Vec<FwRule> {
    let field = |v: &Option<String>| {
        v.as_deref()
            .map(str::trim)
            .filter(|v| !is_any(v))
            .map(String::from)
    };
    raw.rules
        .iter()
        .map(|r| {
            let inbound = r.direction.eq_ignore_ascii_case("inbound");
            FwRule {
                id: r.id.clone(),
                name: if r.name.is_empty() {
                    r.id.clone()
                } else {
                    r.name.clone()
                },
                direction: if inbound { "in" } else { "out" }.into(),
                action: if r.action.eq_ignore_ascii_case("allow") {
                    "allow"
                } else {
                    "block"
                }
                .into(),
                enabled: r.enabled,
                program: field(&r.program),
                protocol: field(&r.protocol),
                ports: if inbound {
                    field(&r.local_port)
                } else {
                    field(&r.remote_port)
                },
                remote: field(&r.remote_address),
                profiles: Some(r.profile.clone()).filter(|p| !p.is_empty()),
                origin: win_origin(r.group.as_deref()).into(),
                findings: win_rule_findings(r, &exists),
            }
        })
        .collect()
}

pub fn win_settings(profiles: &[WinProfile]) -> (Option<bool>, Vec<FwSetting>) {
    let mut s = Vec::new();
    for p in profiles {
        let public = p.name.eq_ignore_ascii_case("public");
        let allow_in = p.inbound.eq_ignore_ascii_case("allow");
        let level = if !p.enabled {
            Some(if public { Level::Risk } else { Level::Warn })
        } else if allow_in {
            Some(Level::Risk)
        } else {
            None
        };
        s.push(FwSetting {
            id: if p.enabled { format!("profile-{}", p.name.to_lowercase()) } else { "firewall".into() },
            label: format!("{} networks", p.name),
            value: if !p.enabled { "Off".into() } else if allow_in { "On, allows incoming by default".into() } else { "On, blocks incoming by default".into() },
            level,
            hint: if !p.enabled {
                Some(format!("The firewall is off on {} networks: rules aren't enforced there.", p.name))
            } else if allow_in {
                Some("Incoming connections not matched by a rule are let in. Set the default to Block in Windows Defender Firewall > Advanced settings.".into())
            } else {
                None
            },
            fixable: !p.enabled,
        });
    }
    let enabled = (!profiles.is_empty()).then(|| profiles.iter().all(|p| p.enabled));
    (enabled, s)
}

fn win_report() -> FirewallReport {
    let mut r = FirewallReport {
        os: "windows".into(),
        backend: "Windows Defender Firewall".into(),
        can_edit: true,
        rules_loaded: true,
        capabilities: Capabilities { by_program: true, by_port: true, outbound: true, remote: true, program_required: false },
        note: Some("Windows ships hundreds of built-in rules, most of them for features that are off. Rules added here are put in the EncShield group.".into()),
        ..Default::default()
    };
    let raw = crate::powershell::run_script(WIN_LIST_SCRIPT, &[], TIMEOUT).and_then(|t| {
        serde_json::from_str::<WinRaw>(&t)
            .map_err(|e| format!("Couldn't read the firewall rules: {e}"))
    });
    match raw {
        Ok(raw) => {
            r.available = true;
            let (enabled, settings) = win_settings(&raw.profiles);
            r.enabled = enabled;
            r.settings = settings;
            r.rules = win_rules(&raw, |p| Path::new(p).exists());
        }
        Err(e) => r.error = Some(e),
    }
    r
}

/// A PowerShell single-quoted literal. PowerShell also treats the curly single quotes as
/// quote characters, so those are doubled too.
fn ps_quote(s: &str) -> String {
    let mut out = String::from("'");
    for c in s.chars() {
        if matches!(c, '\'' | '\u{2018}' | '\u{2019}' | '\u{201A}' | '\u{201B}') {
            out.push(c);
        }
        out.push(c);
    }
    out.push('\'');
    out
}

fn ps_list(items: &[String]) -> String {
    items
        .iter()
        .map(|i| ps_quote(i))
        .collect::<Vec<_>>()
        .join(",")
}

fn win_add_command(r: &Valid) -> String {
    let mut cmd = format!(
        "New-NetFirewallRule -DisplayName {} -Group 'EncShield' -Direction {} -Action {} -Profile Any -Enabled True",
        ps_quote(&r.name),
        if r.inbound { "Inbound" } else { "Outbound" },
        if r.allow { "Allow" } else { "Block" }
    );
    if let Some(p) = &r.program {
        cmd += &format!(" -Program {}", ps_quote(p));
    }
    if let Some(p) = r.protocol {
        cmd += &format!(" -Protocol {}", p.to_uppercase());
    }
    if !r.ports.is_empty() {
        cmd += &format!(
            " {} {}",
            if r.inbound {
                "-LocalPort"
            } else {
                "-RemotePort"
            },
            ps_list(&r.ports)
        );
    }
    if !r.remote.is_empty() {
        cmd += &format!(" -RemoteAddress {}", ps_list(&r.remote));
    }
    cmd + " -ErrorAction Stop | Out-Null"
}

fn win_add(r: &Valid) -> Result<(), String> {
    if r.program.is_none() && r.ports.is_empty() && r.remote.is_empty() {
        return Err(
            "A rule needs a program, a port or an address, or it would match all traffic".into(),
        );
    }
    win_admin(&win_add_command(r))
}

fn win_remove(id: &str) -> Result<(), String> {
    win_admin(&format!(
        "Remove-NetFirewallRule -Name {} -ErrorAction Stop",
        ps_quote(id)
    ))
}

fn access_denied(out: &str) -> bool {
    let o = out.to_lowercase();
    o.contains("access is denied")
        || o.contains("0x80070005")
        || o.contains("permissiondenied")
        || o.contains("access denied")
}

/// Runs a firewall change, asking for elevation (UAC) when the app isn't administrator.
fn win_admin(body: &str) -> Result<(), String> {
    let wrapped = format!("try {{ {body}; 'ok' }} catch {{ $_.Exception.Message }}");
    let out = crate::powershell::run_script(&wrapped, &[], TIMEOUT)?;
    if out.trim() == "ok" {
        return Ok(());
    }
    if !access_denied(&out) {
        return Err(if out.trim().is_empty() {
            "The change failed".into()
        } else {
            out.trim().to_string()
        });
    }
    // The elevated copy can't hand back stdout; it writes its result to a file instead.
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let result = std::env::temp_dir().join(format!("encshield-fw-{nanos}.txt"));
    let inner = format!(
        "$r = try {{ {body}; 'ok' }} catch {{ $_.Exception.Message }}\nSet-Content -LiteralPath {} -Value $r -Encoding UTF8",
        ps_quote(&result.to_string_lossy())
    );
    let encoded = crate::powershell::encode_command(&inner);
    let outer = format!(
        "try {{ Start-Process -FilePath powershell.exe -Verb RunAs -Wait -WindowStyle Hidden -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-EncodedCommand','{encoded}' -ErrorAction Stop; 'started' }} catch {{ 'declined' }}"
    );
    let started = crate::powershell::run_script(&outer, &[], PROMPT_TIMEOUT)?;
    if started.trim() == "declined" {
        return Err("Permission was declined, so nothing was changed.".into());
    }
    let text = std::fs::read_to_string(&result).unwrap_or_default();
    let _ = std::fs::remove_file(&result);
    match text.trim_start_matches('\u{feff}').trim() {
        "ok" => Ok(()),
        "" => Err("The change didn't go through".into()),
        e => Err(e.to_string()),
    }
}

// ---------- Linux (ufw) ----------

fn ufw_path() -> Option<&'static str> {
    ["/usr/sbin/ufw", "/sbin/ufw", "/usr/bin/ufw"]
        .into_iter()
        .find(|p| Path::new(p).exists())
}

fn is_root() -> bool {
    #[cfg(unix)]
    {
        // SAFETY: geteuid has no preconditions and can't fail.
        unsafe { libc::geteuid() == 0 }
    }
    #[cfg(not(unix))]
    {
        false
    }
}

/// Runs a program as root: directly when already root, else through `pkexec`.
fn pkexec(args: &[&str]) -> Result<String, String> {
    let (prog, rest): (&str, Vec<&str>) = if is_root() {
        (args[0], args[1..].to_vec())
    } else {
        ("pkexec", args.to_vec())
    };
    let out = crate::macos::run(prog, &rest, PROMPT_TIMEOUT)?;
    match out.code {
        0 => Ok(out.stdout),
        126 | 127 if prog == "pkexec" => {
            Err("Permission was declined, so nothing was changed.".into())
        }
        _ => Err(format!("{}{}", out.stdout, out.stderr).trim().to_string()),
    }
}

/// A ufw rule as `ufw status` prints it, with spacing collapsed (the id `remove_rule` takes).
fn ufw_norm(line: &str) -> String {
    line.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// `ufw status verbose`: status, default policies and rules.
pub fn parse_ufw(text: &str) -> (Option<bool>, Option<String>, Vec<FwRule>) {
    let mut active = None;
    let mut defaults = None;
    let mut rules = Vec::new();
    let mut in_table = false;
    for line in text.lines() {
        let t = line.trim();
        if let Some(s) = t.strip_prefix("Status:") {
            active = Some(s.trim() == "active");
        } else if let Some(d) = t.strip_prefix("Default:") {
            defaults = Some(d.trim().to_string());
        } else if t.starts_with("--") {
            in_table = true;
        } else if in_table && !t.is_empty() {
            let (body, comment) = t
                .split_once(" # ")
                .map(|(b, c)| (b, Some(c.trim())))
                .unwrap_or((t, None));
            let cols: Vec<&str> = body
                .split("  ")
                .map(str::trim)
                .filter(|c| !c.is_empty())
                .collect();
            if cols.len() < 3 {
                continue;
            }
            let (to, action, from) = (cols[0], cols[1], cols[2]);
            let a = action.to_uppercase();
            let inbound = !a.contains("OUT");
            let allow = a.starts_with("ALLOW") || a.starts_with("LIMIT");
            let (ports, protocol) = match to.split_whitespace().next().unwrap_or("").split_once('/')
            {
                Some((p, proto)) => (Some(p.to_string()), Some(proto.to_string())),
                None => (
                    Some(to.split_whitespace().next().unwrap_or("").to_string()),
                    None,
                ),
            };
            let ports = ports.filter(|p| p.chars().next().is_some_and(|c| c.is_ascii_digit()));
            let remote = if inbound { from } else { to };
            let mut r = FwRule {
                id: ufw_norm(t),
                name: comment.map(String::from).unwrap_or_else(|| ufw_norm(body)),
                direction: if inbound { "in" } else { "out" }.into(),
                action: if allow { "allow" } else { "block" }.into(),
                enabled: true,
                program: None,
                protocol,
                ports: ports.map(|p| p.replace(':', "-")),
                remote: Some(remote.to_string()).filter(|r| !is_any(r)),
                profiles: None,
                origin: "user".into(),
                findings: Vec::new(),
            };
            if allow && inbound && is_any(from) {
                match &r.ports {
                    Some(p) => {
                        let names = risky_ports(p);
                        if !names.is_empty() {
                            r.findings.push(finding(
                                Level::Warn,
                                format!("Opens {} to anyone.", names.join(", ")),
                            ));
                        }
                    }
                    None if is_any(to) => r
                        .findings
                        .push(finding(Level::Risk, "Lets anyone connect on every port.")),
                    None => {}
                }
            }
            rules.push(r);
        }
    }
    (active, defaults, rules)
}

fn linux_report(elevated: bool) -> FirewallReport {
    let mut r = FirewallReport {
        os: "linux".into(),
        backend: "ufw".into(),
        read_needs_admin: !is_root(),
        capabilities: Capabilities {
            by_port: true,
            outbound: true,
            remote: true,
            ..Default::default()
        },
        note: Some(
            "ufw keeps its rules readable only by root, so loading them asks for your password."
                .into(),
        ),
        ..Default::default()
    };
    let Some(ufw) = ufw_path() else {
        r.note = Some("ufw isn't installed. Rules made with firewalld or nftables directly can't be shown here yet.".into());
        return r;
    };
    r.available = true;
    r.can_edit = true;
    // ufw.conf is world-readable and says whether ufw starts at boot.
    r.enabled = std::fs::read_to_string("/etc/ufw/ufw.conf")
        .ok()
        .and_then(|c| {
            c.lines().find_map(|l| {
                l.trim()
                    .strip_prefix("ENABLED=")
                    .map(|v| v.trim().trim_matches('"') == "yes")
            })
        });
    if elevated || is_root() {
        match pkexec(&[ufw, "status", "verbose"]) {
            Ok(text) => {
                let (active, defaults, rules) = parse_ufw(&text);
                r.enabled = active.or(r.enabled);
                r.rules = rules;
                r.rules_loaded = true;
                if let Some(d) = defaults {
                    let allow_in = d.contains("allow (incoming)");
                    r.settings.push(FwSetting {
                        id: "default".into(),
                        label: "Default policy".into(),
                        value: d,
                        level: allow_in.then_some(Level::Risk),
                        hint: allow_in.then(|| "Incoming connections not matched by a rule are let in. Run: sudo ufw default deny incoming".into()),
                        fixable: false,
                    });
                }
            }
            Err(e) => r.error = Some(e),
        }
    }
    let on = r.enabled;
    r.settings.insert(
        0,
        FwSetting {
            id: "firewall".into(),
            label: "Firewall".into(),
            value: match on {
                Some(true) => "On",
                Some(false) => "Off",
                None => "Unknown",
            }
            .into(),
            level: (on == Some(false)).then_some(Level::Risk),
            hint: (on == Some(false)).then(|| "ufw is off: no rules are enforced. Turning it on blocks incoming connections by default; allow SSH first if you connect to this machine remotely.".into()),
            fixable: on == Some(false),
        },
    );
    r
}

fn ufw_add_args(r: &Valid) -> Vec<String> {
    let mut a = vec![
        if r.allow { "allow" } else { "deny" }.to_string(),
        if r.inbound { "in" } else { "out" }.to_string(),
    ];
    let remote = r.remote.first().cloned().unwrap_or_else(|| "any".into());
    if r.inbound {
        a.extend(["from".into(), remote, "to".into(), "any".into()]);
    } else {
        a.extend(["from".into(), "any".into(), "to".into(), remote]);
    }
    if !r.ports.is_empty() {
        a.extend(["port".into(), r.ports.join(",").replace('-', ":")]);
    }
    if let Some(p) = r.protocol {
        a.extend(["proto".into(), p.into()]);
    }
    a.extend(["comment".into(), r.name.clone()]);
    a
}

fn linux_add(r: &Valid) -> Result<(), String> {
    let ufw = ufw_path().ok_or("ufw isn't installed")?;
    if r.program.is_some() {
        return Err("ufw can't match a program; use a port or an address".into());
    }
    if r.ports.is_empty() && r.remote.is_empty() {
        return Err("Give a port or an address, or the rule would match all traffic".into());
    }
    if r.remote.len() > 1 {
        return Err("ufw takes one address or network per rule".into());
    }
    if r.ports.iter().any(|p| p.contains('-')) && r.protocol.is_none() {
        return Err("Port ranges need TCP or UDP".into());
    }
    let args = ufw_add_args(r);
    let mut all: Vec<&str> = vec![ufw];
    all.extend(args.iter().map(String::as_str));
    pkexec(&all).map(|_| ())
}

/// Finds the rule's current number in `ufw status numbered` and deletes it, as root, in one
/// step so the numbers can't shift in between. The rule text arrives as `$1`, never as code.
const UFW_DELETE: &str = r#"n=$("$0" status numbered | awk -v want="$1" '
  match($0, /^\[ *[0-9]+\]/) {
    num = substr($0, 2, RLENGTH - 2); gsub(/ /, "", num)
    rest = substr($0, RLENGTH + 1); gsub(/[ \t]+/, " ", rest); sub(/^ /, "", rest); sub(/ $/, "", rest)
    if (rest == want) { print num; exit }
  }')
[ -n "$n" ] || { echo "That rule is no longer in ufw's list" >&2; exit 3; }
exec "$0" --force delete "$n""#;

fn linux_remove(id: &str) -> Result<(), String> {
    let ufw = ufw_path().ok_or("ufw isn't installed")?;
    pkexec(&["/bin/sh", "-c", UFW_DELETE, ufw, &ufw_norm(id)]).map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_the_mac_app_list() {
        let text = "Total number of apps = 3 \n1 : /Applications/Warp.app \n             (Allow incoming connections)\n2 : /Applications/ChatGPT.app/Contents/Codex (Service).app \n             (Block incoming connections)\n10 : /usr/libexec/x : y \n (Allow incoming connections)\n";
        assert_eq!(
            parse_listapps(text),
            vec![
                ("/Applications/Warp.app".into(), true),
                (
                    "/Applications/ChatGPT.app/Contents/Codex (Service).app".into(),
                    false
                ),
                ("/usr/libexec/x : y".into(), true)
            ]
        );
    }

    #[test]
    fn grades_mac_rules_and_settings() {
        assert_eq!(
            mac_rule_findings("/gone", true, false, "")[0].level,
            Level::Warn
        );
        assert_eq!(
            mac_rule_findings("/private/tmp/x", true, true, "Valid")[0].level,
            Level::Risk
        );
        assert_eq!(
            mac_rule_findings("/Users/a/Downloads/tool", true, true, "NotSigned").len(),
            2
        );
        assert!(mac_rule_findings("/Users/a/Downloads/tool", false, true, "NotSigned").is_empty());
        assert!(mac_rule_findings("/Applications/Warp.app", true, true, "Valid").is_empty());

        let (on, s) = mac_settings(
            "Firewall is enabled. (State = 1)",
            "Firewall stealth mode is off",
            "Firewall has block all state set to disabled.",
            "Automatically allow built-in signed software ENABLED.\nAutomatically allow downloaded signed software ENABLED.",
        );
        assert_eq!(on, Some(true));
        let get = |id: &str| s.iter().find(|x| x.id == id).unwrap();
        assert_eq!(get("firewall").level, None);
        assert!(get("stealth").fixable);
        assert_eq!(get("signed").level, Some(Level::Info));
        let (off, s) = mac_settings(
            "Firewall is disabled. (State = 0)",
            "Firewall stealth mode is on",
            "",
            "",
        );
        assert_eq!(off, Some(false));
        assert_eq!(s[0].level, Some(Level::Risk));
        assert!(s[0].fixable);
    }

    #[test]
    fn reads_windows_rules_and_flags_open_ones() {
        let json = r#"{"rules":[
          {"id":"A","name":"Any program, any port","group":null,"enabled":true,"direction":"Inbound","action":"Allow","profile":"Any","program":"Any","programPath":null,"protocol":"Any","localPort":"Any","remotePort":"Any","remoteAddress":"Any"},
          {"id":"B","name":"RDP","group":"@FirewallAPI.dll,-28752","enabled":true,"direction":"Inbound","action":"Allow","profile":"Public","program":"Any","protocol":"TCP","localPort":"3389","remotePort":"Any","remoteAddress":"Any"},
          {"id":"C","name":"Tool","group":"","enabled":true,"direction":"Inbound","action":"Allow","profile":"Private","program":"C:\\Users\\me\\Downloads\\x.exe","programPath":"C:\\Users\\me\\Downloads\\x.exe","protocol":"TCP","localPort":"Any","remoteAddress":"LocalSubnet"},
          {"id":"D","name":"Off","enabled":false,"direction":"Inbound","action":"Allow","profile":"Any","program":"Any","localPort":"Any","remoteAddress":"Any"},
          {"id":"E","name":"Block out","group":"EncShield","enabled":true,"direction":"Outbound","action":"Block","profile":"Any","program":"C:\\a.exe","programPath":"C:\\a.exe","remotePort":"443"}
        ],"profiles":{"name":"Public","enabled":false,"inbound":"NotConfigured"}}"#;
        let raw: WinRaw = serde_json::from_str(json).unwrap();
        assert_eq!(raw.profiles.len(), 1);
        let rules = win_rules(&raw, |p| p.starts_with("C:\\a"));
        let get = |id: &str| rules.iter().find(|r| r.id == id).unwrap();
        assert_eq!(get("A").findings[0].level, Level::Risk);
        assert_eq!(get("A").program, None);
        assert!(get("B").findings[0]
            .message
            .contains("Remote Desktop (3389)"));
        assert_eq!(get("B").origin, "system");
        let c = &get("C").findings;
        assert!(c
            .iter()
            .any(|f| f.level == Level::Warn && f.message.contains("no longer")));
        assert!(c.iter().any(|f| f.level == Level::Risk));
        assert!(get("D").findings.is_empty());
        let e = get("E");
        assert_eq!(
            (
                e.direction.as_str(),
                e.action.as_str(),
                e.origin.as_str(),
                e.ports.as_deref()
            ),
            ("out", "block", "encshield", Some("443"))
        );
        assert!(e.findings.is_empty());

        let (on, s) = win_settings(&raw.profiles);
        assert_eq!(on, Some(false));
        assert_eq!(
            (s[0].id.as_str(), s[0].level),
            ("firewall", Some(Level::Risk))
        );
    }

    #[test]
    fn builds_safe_windows_commands() {
        let v = validate(&NewRule {
            name: "Bob's ‘rule’".into(),
            direction: "in".into(),
            action: "allow".into(),
            protocol: Some("TCP".into()),
            port: Some("22, 8000-8080".into()),
            remote: Some("192.168.1.0/24".into()),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(
            win_add_command(&v),
            "New-NetFirewallRule -DisplayName 'Bob''s ‘‘rule’’' -Group 'EncShield' -Direction Inbound -Action Allow -Profile Any -Enabled True -Protocol TCP -LocalPort '22','8000-8080' -RemoteAddress '192.168.1.0/24' -ErrorAction Stop | Out-Null"
        );
        assert_eq!(
            ufw_add_args(&v),
            [
                "allow",
                "in",
                "from",
                "192.168.1.0/24",
                "to",
                "any",
                "port",
                "22,8000:8080",
                "proto",
                "tcp",
                "comment",
                "Bob's ‘rule’"
            ]
        );
    }

    #[test]
    fn rejects_bad_input() {
        let base = NewRule {
            name: "x".into(),
            direction: "in".into(),
            action: "allow".into(),
            ..Default::default()
        };
        let with = |f: fn(&mut NewRule)| {
            let mut r = base.clone();
            f(&mut r);
            validate(&r)
        };
        assert!(with(|r| r.port = Some("22; rm -rf /".into())).is_err());
        assert!(with(|r| {
            r.port = Some("22".into());
            r.protocol = Some("tcp".into());
        })
        .is_ok());
        assert!(
            with(|r| r.port = Some("22".into())).is_err(),
            "port needs a protocol"
        );
        assert!(with(|r| {
            r.port = Some("70000".into());
            r.protocol = Some("tcp".into());
        })
        .is_err());
        assert!(with(|r| r.remote = Some("10.0.0.0/33".into())).is_err());
        assert!(with(|r| r.remote = Some("$(evil)".into())).is_err());
        assert!(with(|r| r.remote = Some("fe80::/10, 10.1.2.3".into())).is_ok());
        assert!(with(|r| r.program = Some("relative/path".into())).is_err());
        assert!(with(|r| r.program = Some("/definitely/not/here".into())).is_err());
        assert!(with(|r| r.direction = "sideways".into()).is_err());
        assert!(with(|r| r.name = "a\nb".into()).is_err());
    }

    #[test]
    fn reads_ufw_status() {
        let text = "Status: active\nLogging: on (low)\nDefault: deny (incoming), allow (outgoing), disabled (routed)\nNew profiles: skip\n\nTo                         Action      From\n--                         ------      ----\n22/tcp                     ALLOW IN    Anywhere                   # ssh\n8000:8080/tcp              ALLOW IN    192.168.1.0/24\nAnywhere                   ALLOW IN    Anywhere\n1.2.3.4                    DENY OUT    Anywhere\n22/tcp (v6)                ALLOW IN    Anywhere (v6)\n";
        let (active, defaults, rules) = parse_ufw(text);
        assert_eq!(active, Some(true));
        assert!(defaults.unwrap().starts_with("deny (incoming)"));
        assert_eq!(rules.len(), 5);
        assert_eq!(rules[0].name, "ssh");
        assert_eq!(rules[0].id, "22/tcp ALLOW IN Anywhere # ssh");
        assert!(rules[0].findings[0].message.contains("SSH (22)"));
        assert_eq!(
            (rules[1].ports.as_deref(), rules[1].remote.as_deref()),
            (Some("8000-8080"), Some("192.168.1.0/24"))
        );
        assert!(rules[1].findings.is_empty());
        assert_eq!(rules[2].findings[0].level, Level::Risk);
        assert_eq!(
            (
                rules[3].direction.as_str(),
                rules[3].action.as_str(),
                rules[3].remote.as_deref()
            ),
            ("out", "block", Some("1.2.3.4"))
        );
        assert_eq!(rules[4].findings.len(), 1);
    }

    #[test]
    fn quotes_for_the_shell() {
        assert_eq!(
            sh_quote("/Applications/It's.app"),
            r"'/Applications/It'\''s.app'"
        );
    }

    #[test]
    #[cfg(target_os = "macos")]
    fn reads_this_macs_firewall() {
        let r = report(false);
        assert!(r.available, "{:?}", r.error);
        assert!(r.enabled.is_some());
        assert!(r.settings.iter().any(|s| s.id == "stealth"));
    }
}
