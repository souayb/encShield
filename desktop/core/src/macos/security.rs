//! macOS security posture: FileVault, firewall, Gatekeeper, SIP, XProtect,
//! automatic security updates, remote access services, and account settings.
//!
//! `collect` runs the built-in tools (all readable as a standard user) and
//! keeps only parsed facts; `evaluate` grades them with the same scoring as
//! the Windows checks and is pure, so it's unit-tested on any host.

use serde::Deserialize;

use super::{days_from_iso, is_admin_user, run, today_days, PROBE_TIMEOUT};
use crate::security::{
    check, score, CheckSpec, CheckStatus, SecurityCheck, SecurityReport, UNREADABLE,
};

#[derive(Debug, Default, Clone)]
pub struct RawMacPosture {
    pub os_name: Option<String>,
    pub os_build: Option<String>,
    pub is_admin: bool,
    /// `On`, `Off` or `Encrypting`.
    pub filevault: Option<String>,
    pub firewall_enabled: Option<bool>,
    pub stealth_mode: Option<bool>,
    pub gatekeeper_enabled: Option<bool>,
    /// `enabled`, `disabled` or anything else (custom configuration).
    pub sip: Option<String>,
    pub days_since_xprotect_update: Option<i64>,
    pub days_since_os_update: Option<i64>,
    /// Install security responses / system data files automatically.
    pub auto_security_updates: Option<bool>,
    pub remote_login: Option<bool>,
    pub screen_sharing: Option<bool>,
    pub auto_login_user: Option<String>,
    pub guest_enabled: Option<bool>,
    /// Seconds before a password is required after sleep/screen saver; `Some(None)` = never.
    pub screen_lock_delay: Option<Option<u64>>,
}

pub fn run_checks() -> SecurityReport {
    evaluate(&collect())
}

pub fn collect() -> RawMacPosture {
    let text = |program: &str, args: &[&str]| run(program, args, PROBE_TIMEOUT).ok();
    let mut raw = RawMacPosture {
        is_admin: is_admin_user(),
        ..Default::default()
    };

    if let Some(o) = text("/usr/bin/sw_vers", &[]) {
        let field = |k: &str| {
            o.stdout
                .lines()
                .find_map(|l| l.strip_prefix(k))
                .map(|v| v.trim().to_string())
        };
        raw.os_name = match (field("ProductName:"), field("ProductVersion:")) {
            (Some(name), Some(version)) => Some(format!("{name} {version}")),
            (name, _) => name,
        };
        raw.os_build = field("BuildVersion:");
    }
    raw.filevault = text("/usr/bin/fdesetup", &["status"]).and_then(|o| parse_filevault(&o.stdout));
    let fw = "/usr/libexec/ApplicationFirewall/socketfilterfw";
    raw.firewall_enabled = text(fw, &["--getglobalstate"]).and_then(|o| parse_firewall(&o.stdout));
    raw.stealth_mode = text(fw, &["--getstealthmode"]).and_then(|o| parse_on_off(&o.stdout));
    raw.gatekeeper_enabled = text("/usr/sbin/spctl", &["--status"])
        .and_then(|o| parse_gatekeeper(&format!("{}{}", o.stdout, o.stderr)));
    raw.sip = text("/usr/bin/csrutil", &["status"]).and_then(|o| parse_sip(&o.stdout));

    if let Some(o) = text(
        "/usr/sbin/system_profiler",
        &["SPInstallHistoryDataType", "-json"],
    ) {
        let history = parse_install_history(&o.stdout);
        let today = today_days();
        raw.days_since_xprotect_update = latest(&history, is_xprotect).map(|d| today - d);
        raw.days_since_os_update = latest(&history, is_os_update).map(|d| today - d);
    }

    let su = "/Library/Preferences/com.apple.SoftwareUpdate";
    let critical = text("/usr/bin/defaults", &["read", su, "CriticalUpdateInstall"])
        .map(|o| parse_defaults_bool(&o));
    let config = text("/usr/bin/defaults", &["read", su, "ConfigDataInstall"])
        .map(|o| parse_defaults_bool(&o));
    raw.auto_security_updates = match (critical, config) {
        (Some(c), Some(d)) => Some(c.unwrap_or(true) && d.unwrap_or(true)), // unset = system default (on)
        _ => None,
    };

    // A launchd service is loaded only while the feature is turned on.
    let loaded = |label: &str| {
        run(
            "/bin/launchctl",
            &["print", &format!("system/{label}")],
            PROBE_TIMEOUT,
        )
        .ok()
        .map(|o| o.code == 0)
    };
    raw.remote_login = loaded("com.openssh.sshd");
    raw.screen_sharing = loaded("com.apple.screensharing");

    let lw = "/Library/Preferences/com.apple.loginwindow";
    raw.auto_login_user = text("/usr/bin/defaults", &["read", lw, "autoLoginUser"])
        .map(|o| {
            if o.code == 0 {
                o.stdout.trim().to_string()
            } else {
                String::new()
            }
        })
        .filter(|u| !u.is_empty());
    raw.guest_enabled = text("/usr/bin/defaults", &["read", lw, "GuestEnabled"])
        .map(|o| parse_defaults_bool(&o).unwrap_or(false));
    raw.screen_lock_delay = text("/usr/sbin/sysadminctl", &["-screenLock", "status"])
        .and_then(|o| parse_screen_lock(&format!("{}{}", o.stdout, o.stderr)));
    raw
}

pub fn parse_filevault(text: &str) -> Option<String> {
    let t = text.to_lowercase();
    if t.contains("encryption in progress") || t.contains("decryption in progress") {
        Some("Encrypting".into())
    } else if t.contains("filevault is on") {
        Some("On".into())
    } else if t.contains("filevault is off") {
        Some("Off".into())
    } else {
        None
    }
}

/// `Firewall is enabled. (State = 1)`; state 2 = block all incoming.
pub fn parse_firewall(text: &str) -> Option<bool> {
    let t = text.to_lowercase();
    if t.contains("state = 1") || t.contains("state = 2") || t.contains("is enabled") {
        Some(true)
    } else if t.contains("state = 0") || t.contains("is disabled") {
        Some(false)
    } else {
        None
    }
}

pub fn parse_on_off(text: &str) -> Option<bool> {
    let t = text.to_lowercase();
    if t.contains(" is on") || t.contains("enabled") {
        Some(true)
    } else if t.contains(" is off") || t.contains("disabled") {
        Some(false)
    } else {
        None
    }
}

pub fn parse_gatekeeper(text: &str) -> Option<bool> {
    let t = text.to_lowercase();
    if t.contains("assessments enabled") {
        Some(true)
    } else if t.contains("assessments disabled") {
        Some(false)
    } else {
        None
    }
}

/// `System Integrity Protection status: enabled.` → `enabled`.
pub fn parse_sip(text: &str) -> Option<String> {
    let status = text.split_once("status:")?.1.trim();
    let first = status.lines().next()?.trim().trim_end_matches('.');
    Some(match first {
        "enabled" | "disabled" => first.to_string(),
        other => other.to_string(),
    })
}

/// `defaults read` prints `1`/`0` (or `true`/`false`); a missing key exits non-zero.
fn parse_defaults_bool(o: &super::Output) -> Option<bool> {
    if o.code != 0 {
        return None;
    }
    match o.stdout.trim() {
        "1" | "true" | "YES" => Some(true),
        "0" | "false" | "NO" => Some(false),
        _ => None,
    }
}

/// `sysadminctl -screenLock status` (prints on stderr, prefixed with a timestamp):
/// `screenLock delay is 300 seconds`, `screenLock delay is immediate`, `screenLock is off`.
pub fn parse_screen_lock(text: &str) -> Option<Option<u64>> {
    let t = text.to_lowercase();
    if t.contains("screenlock is off") {
        return Some(None);
    }
    let rest = t.split_once("screenlock delay is ")?.1;
    if rest.starts_with("immediate") {
        return Some(Some(0));
    }
    rest.split_whitespace().next()?.parse().ok().map(Some)
}

#[derive(Debug, Deserialize)]
struct InstallHistory {
    #[serde(rename = "SPInstallHistoryDataType", default)]
    items: Vec<InstallItem>,
}

#[derive(Debug, Deserialize, Clone)]
pub struct InstallItem {
    #[serde(rename = "_name", default)]
    pub name: String,
    #[serde(default)]
    pub install_date: String,
    #[serde(default)]
    pub package_source: String,
}

pub fn parse_install_history(json: &str) -> Vec<InstallItem> {
    serde_json::from_str::<InstallHistory>(json)
        .map(|h| h.items)
        .unwrap_or_default()
}

fn latest(items: &[InstallItem], pick: fn(&InstallItem) -> bool) -> Option<i64> {
    items
        .iter()
        .filter(|i| pick(i))
        .filter_map(|i| days_from_iso(&i.install_date))
        .max()
}

pub fn is_xprotect(item: &InstallItem) -> bool {
    item.package_source == "package_source_apple" && item.name.starts_with("XProtect")
}

/// `macOS 26.6.2` and Rapid/Background Security Responses, but not the
/// `macOS Sonoma` installer app or developer tools.
pub fn is_os_update(item: &InstallItem) -> bool {
    if item.package_source != "package_source_apple" {
        return false;
    }
    let name = item.name.as_str();
    let versioned = name
        .strip_prefix("macOS ")
        .is_some_and(|rest| rest.starts_with(|c: char| c.is_ascii_digit()));
    versioned || name.contains("Security Response") || name.contains("Background Security")
}

pub fn evaluate(raw: &RawMacPosture) -> SecurityReport {
    let checks = vec![
        filevault_check(raw),
        gatekeeper_check(raw),
        xprotect_check(raw),
        auto_updates_check(raw),
        os_update_check(raw),
        sip_check(raw),
        firewall_check(raw),
        stealth_check(raw),
        remote_login_check(raw),
        screen_sharing_check(raw),
        screen_lock_check(raw),
        auto_login_check(raw),
        guest_check(raw),
    ];
    SecurityReport {
        supported: true,
        score: score(&checks),
        os_name: raw.os_name.clone(),
        os_build: raw.os_build.clone(),
        is_admin: raw.is_admin,
        checks,
        error: None,
    }
}

fn filevault_check(raw: &RawMacPosture) -> SecurityCheck {
    let spec = CheckSpec {
        id: "filevault",
        category: "Data protection",
        title: "Startup disk encrypted (FileVault)",
        weight: 3,
    };
    let fix = Some("Open System Settings > Privacy & Security > FileVault and click Turn On.");
    match raw.filevault.as_deref() {
        Some("On") => check(spec, CheckStatus::Pass, "FileVault is on", fix),
        Some("Encrypting") => check(
            spec,
            CheckStatus::Warn,
            "FileVault encryption is in progress",
            fix,
        ),
        Some(_) => check(
            spec,
            CheckStatus::Fail,
            "FileVault is off: anyone with the Mac can read the disk",
            fix,
        ),
        None => check(spec, CheckStatus::Unknown, UNREADABLE, fix),
    }
}

fn gatekeeper_check(raw: &RawMacPosture) -> SecurityCheck {
    let spec = CheckSpec {
        id: "gatekeeper",
        category: "Malware protection",
        title: "Gatekeeper app checks",
        weight: 3,
    };
    let fix = Some("Run `sudo spctl --global-enable` in Terminal, then check System Settings > Privacy & Security > Allow applications from.");
    match raw.gatekeeper_enabled {
        Some(true) => check(
            spec,
            CheckStatus::Pass,
            "Gatekeeper checks downloaded apps before they open",
            fix,
        ),
        Some(false) => check(
            spec,
            CheckStatus::Fail,
            "Gatekeeper is disabled: unsigned apps open without any check",
            fix,
        ),
        None => check(spec, CheckStatus::Unknown, UNREADABLE, fix),
    }
}

fn xprotect_check(raw: &RawMacPosture) -> SecurityCheck {
    let spec = CheckSpec {
        id: "xprotect",
        category: "Malware protection",
        title: "XProtect malware definitions up to date",
        weight: 2,
    };
    let fix = Some("Turn on System Settings > General > Software Update > Automatic Updates > Install Security Responses and system files.");
    match raw.days_since_xprotect_update {
        Some(days) if days <= 30 => check(
            spec,
            CheckStatus::Pass,
            format!("Definitions updated {days} day(s) ago"),
            fix,
        ),
        Some(days) if days <= 60 => check(
            spec,
            CheckStatus::Warn,
            format!("Definitions updated {days} days ago"),
            fix,
        ),
        Some(days) => check(
            spec,
            CheckStatus::Fail,
            format!("Definitions updated {days} days ago"),
            fix,
        ),
        None => check(
            spec,
            CheckStatus::Unknown,
            "Update history could not be read",
            fix,
        ),
    }
}

fn auto_updates_check(raw: &RawMacPosture) -> SecurityCheck {
    let spec = CheckSpec {
        id: "auto-security-updates",
        category: "Malware protection",
        title: "Automatic security updates",
        weight: 2,
    };
    let fix = Some("Open System Settings > General > Software Update > Automatic Updates and turn on \"Install Security Responses and system files\".");
    match raw.auto_security_updates {
        Some(true) => check(
            spec,
            CheckStatus::Pass,
            "Security responses and system data files install automatically",
            fix,
        ),
        Some(false) => check(
            spec,
            CheckStatus::Fail,
            "Security responses or malware definition updates are not installed automatically",
            fix,
        ),
        None => check(spec, CheckStatus::Unknown, UNREADABLE, fix),
    }
}

fn os_update_check(raw: &RawMacPosture) -> SecurityCheck {
    let spec = CheckSpec {
        id: "os-update",
        category: "Device",
        title: "Recent macOS updates",
        weight: 3,
    };
    let fix =
        Some("Open System Settings > General > Software Update and install available updates.");
    match raw.days_since_os_update {
        Some(days) if days <= 45 => check(
            spec,
            CheckStatus::Pass,
            format!("Last macOS update installed {days} day(s) ago"),
            fix,
        ),
        Some(days) if days <= 90 => check(
            spec,
            CheckStatus::Warn,
            format!("Last macOS update installed {days} days ago"),
            fix,
        ),
        Some(days) => check(
            spec,
            CheckStatus::Fail,
            format!("Last macOS update installed {days} days ago"),
            fix,
        ),
        None => check(
            spec,
            CheckStatus::Unknown,
            "Update history could not be read",
            fix,
        ),
    }
}

fn sip_check(raw: &RawMacPosture) -> SecurityCheck {
    let spec = CheckSpec {
        id: "sip",
        category: "Device",
        title: "System Integrity Protection",
        weight: 3,
    };
    let fix = Some("Start up in Recovery, open Terminal and run `csrutil enable`, then restart.");
    match raw.sip.as_deref() {
        Some("enabled") => check(
            spec,
            CheckStatus::Pass,
            "System files are protected from modification",
            fix,
        ),
        Some("disabled") => check(
            spec,
            CheckStatus::Fail,
            "SIP is disabled: malware with admin rights can modify the system",
            fix,
        ),
        Some(other) => check(
            spec,
            CheckStatus::Warn,
            format!("SIP has a custom configuration ({other})"),
            fix,
        ),
        None => check(spec, CheckStatus::Unknown, UNREADABLE, fix),
    }
}

fn firewall_check(raw: &RawMacPosture) -> SecurityCheck {
    let spec = CheckSpec {
        id: "firewall",
        category: "Network",
        title: "Firewall",
        weight: 2,
    };
    let fix = Some("Open System Settings > Network > Firewall and turn it on.");
    match raw.firewall_enabled {
        Some(true) => check(
            spec,
            CheckStatus::Pass,
            "The application firewall is on",
            fix,
        ),
        Some(false) => check(
            spec,
            CheckStatus::Warn,
            "The firewall is off: any app can accept incoming connections",
            fix,
        ),
        None => check(spec, CheckStatus::Unknown, UNREADABLE, fix),
    }
}

fn stealth_check(raw: &RawMacPosture) -> SecurityCheck {
    let spec = CheckSpec {
        id: "stealth-mode",
        category: "Network",
        title: "Firewall stealth mode",
        weight: 1,
    };
    let fix = Some(
        "Open System Settings > Network > Firewall > Options and turn on \"Enable stealth mode\".",
    );
    match (raw.firewall_enabled, raw.stealth_mode) {
        (Some(false), _) => check(
            spec,
            CheckStatus::Warn,
            "Not in effect while the firewall is off",
            fix,
        ),
        (_, Some(true)) => check(
            spec,
            CheckStatus::Pass,
            "The Mac doesn't answer probes such as ping",
            fix,
        ),
        (_, Some(false)) => check(
            spec,
            CheckStatus::Warn,
            "The Mac answers network probes, which makes it easier to find",
            fix,
        ),
        _ => check(spec, CheckStatus::Unknown, UNREADABLE, fix),
    }
}

fn remote_login_check(raw: &RawMacPosture) -> SecurityCheck {
    let spec = CheckSpec {
        id: "remote-login",
        category: "Network",
        title: "Remote Login (SSH) exposure",
        weight: 2,
    };
    let fix =
        Some("If you don't use it, turn off System Settings > General > Sharing > Remote Login.");
    match raw.remote_login {
        Some(false) => check(spec, CheckStatus::Pass, "Remote Login is off", fix),
        Some(true) => check(
            spec,
            CheckStatus::Warn,
            "Remote Login (SSH) is on and accepts connections from the network",
            fix,
        ),
        None => check(spec, CheckStatus::Unknown, UNREADABLE, fix),
    }
}

fn screen_sharing_check(raw: &RawMacPosture) -> SecurityCheck {
    let spec = CheckSpec {
        id: "screen-sharing",
        category: "Network",
        title: "Screen Sharing exposure",
        weight: 2,
    };
    let fix = Some("If you don't use it, turn off System Settings > General > Sharing > Screen Sharing (and Remote Management).");
    match raw.screen_sharing {
        Some(false) => check(spec, CheckStatus::Pass, "Screen Sharing is off", fix),
        Some(true) => check(
            spec,
            CheckStatus::Warn,
            "Screen Sharing is on and accepts connections from the network",
            fix,
        ),
        None => check(spec, CheckStatus::Unknown, UNREADABLE, fix),
    }
}

fn screen_lock_check(raw: &RawMacPosture) -> SecurityCheck {
    let spec = CheckSpec {
        id: "screen-lock",
        category: "Accounts",
        title: "Password required after sleep",
        weight: 2,
    };
    let fix = Some("Open System Settings > Lock Screen and set \"Require password after screen saver begins or display is turned off\" to 5 minutes or less.");
    match raw.screen_lock_delay {
        Some(Some(0)) => check(
            spec,
            CheckStatus::Pass,
            "A password is required immediately",
            fix,
        ),
        Some(Some(secs)) if secs <= 300 => check(
            spec,
            CheckStatus::Pass,
            format!(
                "A password is required after {} minute(s)",
                secs.div_ceil(60)
            ),
            fix,
        ),
        Some(Some(secs)) => check(
            spec,
            CheckStatus::Warn,
            format!("A password is only required after {} minutes", secs / 60),
            fix,
        ),
        Some(None) => check(
            spec,
            CheckStatus::Fail,
            "No password is required to wake the Mac",
            fix,
        ),
        None => check(spec, CheckStatus::Unknown, UNREADABLE, fix),
    }
}

fn auto_login_check(raw: &RawMacPosture) -> SecurityCheck {
    let spec = CheckSpec {
        id: "auto-login",
        category: "Accounts",
        title: "Automatic login disabled",
        weight: 2,
    };
    let fix =
        Some("Open System Settings > Users & Groups and set \"Automatically log in as\" to Off.");
    match &raw.auto_login_user {
        None => check(
            spec,
            CheckStatus::Pass,
            "The Mac asks for a password at startup",
            fix,
        ),
        Some(user) => check(
            spec,
            CheckStatus::Fail,
            format!("Logs in as {user} automatically at startup"),
            fix,
        ),
    }
}

fn guest_check(raw: &RawMacPosture) -> SecurityCheck {
    let spec = CheckSpec {
        id: "guest-account",
        category: "Accounts",
        title: "Guest account disabled",
        weight: 1,
    };
    let fix = Some("Open System Settings > Users & Groups > Guest User and turn off \"Allow guests to log in to this computer\".");
    match raw.guest_enabled {
        Some(false) => check(spec, CheckStatus::Pass, "The guest account is off", fix),
        Some(true) => check(
            spec,
            CheckStatus::Fail,
            "Anyone can log in as Guest without a password",
            fix,
        ),
        None => check(spec, CheckStatus::Unknown, UNREADABLE, fix),
    }
}
