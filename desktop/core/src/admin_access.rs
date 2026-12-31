//! When administrator access was used on this computer, by whom, and for what.
//!
//! Every platform already writes these moments to a system log; this module reads them back
//! and turns them into one timeline:
//!
//! - **macOS** (`crate::macos::admin_access`): the authorization daemon logs each time an
//!   administrator name and password (or Touch ID) is entered, the right it unlocked
//!   ("install software", "change Security & Privacy settings", "run with administrator
//!   privileges"...) and which app asked; failed and cancelled prompts too. `sudo`, `su` and
//!   SSH sign-ins come from the same unified log. Readable without root by an admin user.
//! - **Linux**: the system journal's `sudo`, `su`, `pkexec` and `sshd` messages. Reading it
//!   needs membership of `systemd-journal`, `adm` or `wheel`; the report says so otherwise.
//! - **Windows**: the Security event log (sign-ins with an elevated token, failed sign-ins,
//!   `runas` with explicit credentials, accounts added to Administrators). Windows only lets
//!   administrators read that log, so a non-elevated app gets a clear "run as administrator".
//!
//! The parsers are plain functions over log text so they're unit-tested on every host.

use serde::Serialize;

#[derive(Debug, Serialize, Clone, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AdminEvent {
    pub at_ms: u64,
    /// `prompt` (admin password entered in a system dialog), `no-prompt` (a third-party app
    /// used an admin right without a dialog), `sudo`, `su`, `pkexec`, `remote-login`,
    /// `sign-in` (Windows elevated sign-in), `explicit-credentials` (Windows `runas`),
    /// `group-change` (account added to an administrators group).
    pub kind: String,
    pub success: bool,
    /// `high`, `medium` or `info`, same words as the rest of the app.
    pub severity: String,
    /// One line: "Administrator password entered", "Command run as root", ...
    pub title: String,
    /// What it was for: the right in plain words, the command, the group.
    pub detail: String,
    /// Account whose credentials were used.
    pub user: Option<String>,
    /// Account the action ran as (`root`, a group name on Windows).
    pub target_user: Option<String>,
    /// Program that asked for the access.
    pub app: Option<String>,
    pub app_path: Option<String>,
    pub command: Option<String>,
    pub remote_address: Option<String>,
    /// Raw macOS authorization right or Windows event id, for the details view.
    pub raw: Option<String>,
}

#[derive(Debug, Serialize, Clone, Default)]
#[serde(rename_all = "camelCase")]
pub struct AdminAccessReport {
    pub supported: bool,
    pub platform: String,
    /// Events in the requested window, newest first.
    pub events: Vec<AdminEvent>,
    /// How far back the history goes.
    pub history_since_ms: u64,
    /// `needs-admin` (Windows), `needs-journal-group` (Linux), or a message.
    pub error: Option<String>,
}

/// Keeps what has been read between polls so each refresh only reads new log entries.
#[derive(Default)]
pub struct AdminAccessMonitor {
    mac: crate::macos::admin_access::Monitor,
    other: IncrementalLog,
}

impl AdminAccessMonitor {
    pub fn report(&mut self, hours: u32) -> AdminAccessReport {
        let platform = std::env::consts::OS.to_string();
        let window_start = now_ms().saturating_sub(u64::from(hours.max(1)) * 3_600_000);
        let (error, since) = match platform.as_str() {
            "macos" => (self.mac.refresh().err(), self.mac.loaded_since_ms),
            "linux" => (
                self.other.refresh(linux_read).err(),
                self.other.loaded_since_ms,
            ),
            "windows" => (
                self.other.refresh(windows_read).err(),
                self.other.loaded_since_ms,
            ),
            _ => {
                return AdminAccessReport {
                    platform,
                    error: Some(
                        "Administrator access history isn't available on this system".into(),
                    ),
                    ..Default::default()
                }
            }
        };
        let all = if platform == "macos" {
            &self.mac.events
        } else {
            &self.other.events
        };
        let mut events: Vec<AdminEvent> = all
            .iter()
            .filter(|e| e.at_ms >= window_start)
            .cloned()
            .collect();
        events.sort_by_key(|e| std::cmp::Reverse(e.at_ms));
        AdminAccessReport {
            supported: true,
            platform,
            events,
            history_since_ms: since.max(window_start),
            error,
        }
    }
}

/// First read goes this far back; later reads continue from the newest event.
pub const INITIAL_HOURS: u32 = 72;

/// Linux and Windows: each read returns events at or after `since_ms`.
#[derive(Default)]
struct IncrementalLog {
    events: Vec<AdminEvent>,
    next_ms: Option<u64>,
    loaded_since_ms: u64,
}

impl IncrementalLog {
    fn refresh(&mut self, read: fn(u64) -> Result<Vec<AdminEvent>, String>) -> Result<(), String> {
        let since = match self.next_ms {
            Some(ms) => ms,
            None => {
                self.loaded_since_ms =
                    now_ms().saturating_sub(u64::from(INITIAL_HOURS) * 3_600_000);
                self.loaded_since_ms
            }
        };
        let started = now_ms();
        let fresh = read(since)?;
        merge(&mut self.events, fresh);
        // Overlap by a few seconds; `merge` drops the duplicates.
        self.next_ms = Some(started.saturating_sub(5_000));
        Ok(())
    }
}

/// Appends events that aren't already present (same time, kind and detail).
pub fn merge(into: &mut Vec<AdminEvent>, fresh: Vec<AdminEvent>) {
    for e in fresh {
        if !into.iter().any(|x| {
            x.at_ms == e.at_ms && x.kind == e.kind && x.detail == e.detail && x.user == e.user
        }) {
            into.push(e);
        }
    }
    into.sort_by_key(|e| e.at_ms);
}

pub fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn event(
    at_ms: u64,
    kind: &str,
    success: bool,
    severity: &str,
    title: &str,
    detail: String,
) -> AdminEvent {
    AdminEvent {
        at_ms,
        kind: kind.into(),
        success,
        severity: severity.into(),
        title: title.into(),
        detail,
        user: None,
        target_user: None,
        app: None,
        app_path: None,
        command: None,
        remote_address: None,
        raw: None,
    }
}

// ---------- sudo, su, pkexec, sshd: same message formats on macOS and Linux ----------

/// `key=value` pairs from a sudo/pkexec line: `TTY=ttys001 ; PWD=/x ; USER=root ; COMMAND=/bin/ls -l`
/// (sudo) or `[USER=root] [TTY=unknown] [CWD=/x] [COMMAND=/usr/bin/tcpdump]` (pkexec).
fn field<'a>(msg: &'a str, key: &str) -> Option<&'a str> {
    let start = msg.find(&format!("{key}="))? + key.len() + 1;
    let rest = &msg[start..];
    // COMMAND is last and may contain ';' or ']' itself.
    let end = if key == "COMMAND" {
        rest.strip_suffix(']').map_or(rest.len(), str::len)
    } else {
        rest.find([';', ']']).unwrap_or(rest.len())
    };
    Some(rest[..end].trim()).filter(|v| !v.is_empty())
}

/// One sudo log line → event. `  alice : TTY=ttys001 ; PWD=/Users/alice ; USER=root ; COMMAND=/usr/bin/id`
/// Failures put the reason between the user and the fields:
/// `alice : 3 incorrect password attempts ; TTY=...`, `bob : user NOT in sudoers ; ...`.
pub fn parse_sudo(at_ms: u64, msg: &str) -> Option<AdminEvent> {
    let command = field(msg, "COMMAND")?;
    let (user, rest) = msg.trim().split_once(" : ")?;
    let target = field(msg, "USER").unwrap_or("root");
    let reason = rest.split(" ; ").next().unwrap_or_default().trim();
    let failure =
        !reason.starts_with("TTY=") && !reason.starts_with("PWD=") && !reason.starts_with("HOST=");
    let mut e = if !failure {
        event(
            at_ms,
            "sudo",
            true,
            "info",
            &format!("Command run as {target}"),
            command.to_string(),
        )
    } else {
        let not_allowed = reason.contains("NOT in sudoers") || reason.contains("not allowed");
        // A script or tool ran sudo where it couldn't ask for the password.
        let no_tty = reason.contains("password is required");
        let title = if no_tty {
            "sudo stopped: no password given"
        } else if not_allowed {
            "sudo refused: not an administrator"
        } else if reason.contains("incorrect password") {
            "sudo: wrong password"
        } else {
            "sudo refused"
        };
        let severity = if not_allowed {
            "high"
        } else if no_tty {
            "info"
        } else {
            "medium"
        };
        let mut e = event(at_ms, "sudo", false, severity, title, command.to_string());
        e.raw = Some(reason.to_string());
        e
    };
    e.user = Some(user.trim().to_string());
    e.target_user = Some(target.to_string());
    e.command = Some(command.to_string());
    e.app = field(msg, "TTY")
        .filter(|t| *t != "unknown")
        .map(|t| format!("Terminal ({t})"));
    Some(e)
}

/// pkexec (polkit): `alice: Executing command [USER=root] [TTY=unknown] [CWD=/home/alice] [COMMAND=/usr/bin/tcpdump -i any]`
/// or `alice: Error executing command as another user: Not authorized [USER=root] ...`.
pub fn parse_pkexec(at_ms: u64, msg: &str) -> Option<AdminEvent> {
    let command = field(msg, "COMMAND")?;
    let (user, rest) = msg.trim().split_once(':')?;
    let target = field(msg, "USER").unwrap_or("root");
    let ok = rest.trim_start().starts_with("Executing command");
    let mut e = if ok {
        event(
            at_ms,
            "pkexec",
            true,
            "info",
            &format!("Command run as {target} (polkit)"),
            command.to_string(),
        )
    } else {
        event(
            at_ms,
            "pkexec",
            false,
            "medium",
            "polkit refused a command",
            command.to_string(),
        )
    };
    e.user = Some(user.trim().to_string());
    e.target_user = Some(target.to_string());
    e.command = Some(command.to_string());
    Some(e)
}

/// su: `alice to root on /dev/ttys001` (macOS), `BAD SU alice to root on /dev/ttys001`,
/// Linux (util-linux) `(to root) alice on pts/0` and `FAILED SU (to root) alice on pts/0`.
pub fn parse_su(at_ms: u64, msg: &str) -> Option<AdminEvent> {
    let msg = msg.trim();
    let (failed, body) = if let Some(rest) = msg
        .strip_prefix("BAD SU ")
        .or_else(|| msg.strip_prefix("FAILED SU "))
    {
        (true, rest)
    } else {
        (false, msg)
    };
    let (user, target, tty) = if let Some(rest) = body.strip_prefix("(to ") {
        let (target, rest) = rest.split_once(')')?;
        let (user, tty) = rest.trim().split_once(" on ")?;
        (user, target, tty)
    } else {
        let (user, rest) = body.split_once(" to ")?;
        let (target, tty) = rest.split_once(" on ")?;
        (user, target, tty)
    };
    if user.contains(' ') || target.contains(' ') {
        return None;
    }
    let mut e = if failed {
        event(
            at_ms,
            "su",
            false,
            "medium",
            &format!("Failed to switch to {target}"),
            format!("su on {}", tty.trim()),
        )
    } else {
        let sev = if target == "root" { "medium" } else { "info" };
        event(
            at_ms,
            "su",
            true,
            sev,
            &format!("Switched to {target}"),
            format!("su on {}", tty.trim()),
        )
    };
    e.user = Some(user.to_string());
    e.target_user = Some(target.to_string());
    Some(e)
}

/// sshd: `Accepted publickey for alice from 192.0.2.4 port 50122 ssh2: ED25519 SHA256:…`,
/// `Failed password for alice from 192.0.2.4 port 50122 ssh2`,
/// `Failed password for invalid user admin from 203.0.113.9 port 4242 ssh2`,
/// `Invalid user admin from 203.0.113.9 port 4242`.
pub fn parse_sshd(at_ms: u64, msg: &str) -> Option<AdminEvent> {
    let msg = msg.trim();
    let address = |s: &str| {
        s.split_once(" from ")
            .map(|(_, r)| r.split_whitespace().next().unwrap_or_default().to_string())
    };
    if let Some(rest) = msg.strip_prefix("Accepted ") {
        let (method, rest) = rest.split_once(" for ")?;
        let user = rest.split(" from ").next()?.trim();
        let mut e = event(
            at_ms,
            "remote-login",
            true,
            "medium",
            "Remote sign-in (SSH)",
            format!("Signed in with {method}"),
        );
        e.user = Some(user.to_string());
        e.remote_address = address(rest);
        return Some(e);
    }
    let failed_user = if let Some(rest) = msg.strip_prefix("Failed ") {
        let (method, rest) = rest.split_once(" for ")?;
        let user = rest
            .trim_start_matches("invalid user ")
            .split(" from ")
            .next()?
            .trim()
            .to_string();
        Some((format!("Wrong {method}"), user, rest))
    } else {
        msg.strip_prefix("Invalid user ").map(|rest| {
            (
                "Unknown account".to_string(),
                rest.split(" from ")
                    .next()
                    .unwrap_or_default()
                    .trim()
                    .to_string(),
                rest,
            )
        })
    };
    let (detail, user, rest) = failed_user?;
    let mut e = event(
        at_ms,
        "remote-login",
        false,
        "medium",
        "Failed remote sign-in (SSH)",
        detail,
    );
    e.user = Some(user).filter(|u| !u.is_empty());
    e.remote_address = address(rest);
    Some(e)
}

// ---------- Linux: systemd journal ----------

fn linux_read(since_ms: u64) -> Result<Vec<AdminEvent>, String> {
    let since = format!("@{}", since_ms / 1000);
    let out = crate::macos::run(
        "journalctl",
        &[
            "--no-pager",
            "-q",
            "-o",
            "json",
            "--since",
            &since,
            "_COMM=sudo",
            "+",
            "_COMM=su",
            "+",
            "_COMM=pkexec",
            "+",
            "_COMM=sshd",
            "+",
            "_COMM=sshd-session",
        ],
        std::time::Duration::from_secs(60),
    )
    .map_err(|e| {
        if e.contains("No such file") {
            "journalctl isn't available: this history needs systemd's journal".to_string()
        } else {
            e
        }
    })?;
    if out.stdout.trim().is_empty()
        && (out.stderr.contains("insufficient permissions")
            || out.stderr.contains("not seeing messages"))
    {
        return Err("needs-journal-group".into());
    }
    Ok(parse_journal(&out.stdout))
}

/// `journalctl -o json` lines → events.
pub fn parse_journal(text: &str) -> Vec<AdminEvent> {
    text.lines()
        .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
        .filter_map(|v| {
            let us: u64 = v.get("__REALTIME_TIMESTAMP")?.as_str()?.parse().ok()?;
            let msg = v.get("MESSAGE")?.as_str()?;
            let at = us / 1000;
            match v.get("_COMM").and_then(|c| c.as_str()).unwrap_or_default() {
                "sudo" => parse_sudo(at, msg),
                "pkexec" => parse_pkexec(at, msg),
                "su" => parse_su(at, msg),
                "sshd" | "sshd-session" => parse_sshd(at, msg),
                _ => None,
            }
        })
        .collect()
}

// ---------- Windows: Security event log ----------

/// Reads the Security log's admin-related events since a time and prints one JSON object per
/// event with its named fields. Event ids: 4624 sign-in, 4625 failed sign-in, 4648 explicit
/// credentials (`runas`), 4728/4732/4756 member added to a security group.
pub(crate) const WINDOWS_SCRIPT: &str = r#"
$since = [DateTimeOffset]::FromUnixTimeMilliseconds([int64]$env:DA_SINCE_MS).LocalDateTime
try {
  $events = Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4624, 4625, 4648, 4728, 4732, 4756; StartTime = $since } -MaxEvents 5000 -ErrorAction Stop
} catch {
  if ($_.Exception -is [System.UnauthorizedAccessException] -or "$($_.Exception.Message)" -match 'unauthorized|access is denied|privilege') { Write-Output 'NEEDS_ADMIN'; exit 0 }
  if ("$($_.Exception.Message)" -match 'No events were found') { exit 0 }
  Write-Output "ERROR $($_.Exception.Message)"; exit 0
}
foreach ($e in $events) {
  $fields = @{}
  foreach ($d in ([xml]$e.ToXml()).Event.EventData.Data) { $fields[$d.Name] = [string]$d.'#text' }
  [pscustomobject]@{ id = $e.Id; ms = [DateTimeOffset]::new($e.TimeCreated).ToUnixTimeMilliseconds(); f = $fields } | ConvertTo-Json -Compress -Depth 3
}
"#;

fn windows_read(since_ms: u64) -> Result<Vec<AdminEvent>, String> {
    let since = since_ms.to_string();
    let out = crate::powershell::run_script(
        WINDOWS_SCRIPT,
        &[("DA_SINCE_MS", &since)],
        std::time::Duration::from_secs(90),
    )?;
    if out.lines().any(|l| l.trim() == "NEEDS_ADMIN") {
        return Err("needs-admin".into());
    }
    if let Some(err) = out.lines().find_map(|l| l.trim().strip_prefix("ERROR ")) {
        return Err(err.to_string());
    }
    Ok(parse_windows(&out))
}

/// Logon types that are a person at the keyboard or over Remote Desktop.
fn logon_type(t: &str) -> Option<&'static str> {
    match t {
        "2" => Some("at this computer"),
        "7" => Some("unlocking this computer"),
        "10" => Some("over Remote Desktop"),
        "11" => Some("with cached credentials"),
        _ => None,
    }
}

/// Machine and service accounts sign in all day; they aren't a person using admin rights.
fn is_service_account(user: &str, domain: &str) -> bool {
    user.is_empty()
        || user == "-"
        || user.ends_with('$')
        || matches!(
            domain.to_ascii_uppercase().as_str(),
            "NT AUTHORITY" | "WINDOW MANAGER" | "FONT DRIVER HOST"
        )
        || matches!(
            user.to_ascii_uppercase().as_str(),
            "SYSTEM" | "LOCAL SERVICE" | "NETWORK SERVICE" | "ANONYMOUS LOGON"
        )
}

/// The well-known SIDs of groups that grant administrator rights.
fn is_admin_group(sid: &str, name: &str) -> bool {
    sid == "S-1-5-32-544"
        || sid.ends_with("-512")
        || sid.ends_with("-519")
        || name.eq_ignore_ascii_case("Administrators")
        || name.eq_ignore_ascii_case("Domain Admins")
}

/// The JSON lines printed by `WINDOWS_SCRIPT` → events.
pub fn parse_windows(text: &str) -> Vec<AdminEvent> {
    #[derive(serde::Deserialize)]
    struct Line {
        id: u32,
        ms: u64,
        f: std::collections::HashMap<String, Option<String>>,
    }
    text.lines()
        .filter_map(|l| serde_json::from_str::<Line>(l.trim()).ok())
        .filter_map(|l| {
            let get = |k: &str| l.f.get(k).cloned().flatten().unwrap_or_default();
            let user = get("TargetUserName");
            let domain = get("TargetDomainName");
            let account = if domain.is_empty() || domain == "-" {
                user.clone()
            } else {
                format!("{domain}\\{user}")
            };
            let ip = Some(get("IpAddress"))
                .filter(|a| !a.is_empty() && a != "-" && a != "::1" && a != "127.0.0.1");
            let process = Some(get("ProcessName")).filter(|p| !p.is_empty() && p != "-");
            let mut e = match l.id {
                4624 => {
                    // ElevatedToken: %%1842 = yes. Only people signing in with admin rights.
                    let how = logon_type(&get("LogonType"))?;
                    if get("ElevatedToken") != "%%1842" || is_service_account(&user, &domain) {
                        return None;
                    }
                    let remote = get("LogonType") == "10";
                    let mut e = event(
                        l.ms,
                        if remote { "remote-login" } else { "sign-in" },
                        true,
                        if remote { "medium" } else { "info" },
                        "Signed in with administrator rights",
                        format!("Signed in {how}"),
                    );
                    e.user = Some(account);
                    e
                }
                4625 => {
                    let how = logon_type(&get("LogonType")).or(if get("LogonType") == "3" {
                        Some("over the network")
                    } else {
                        None
                    })?;
                    if user.ends_with('$') {
                        return None;
                    }
                    let mut e = event(
                        l.ms,
                        if get("LogonType") == "2" {
                            "sign-in"
                        } else {
                            "remote-login"
                        },
                        false,
                        "medium",
                        "Failed sign-in",
                        format!("Wrong password or unknown account, {how}"),
                    );
                    e.user = Some(account).filter(|a| !a.is_empty() && a != "-");
                    e
                }
                4648 => {
                    let subject = get("SubjectUserName");
                    if is_service_account(&user, &domain)
                        || is_service_account(&subject, &get("SubjectDomainName"))
                    {
                        return None;
                    }
                    let mut e = event(
                        l.ms,
                        "explicit-credentials",
                        true,
                        "info",
                        "Ran a program with another account's password",
                        format!("As {account}"),
                    );
                    e.user = Some(subject);
                    e.target_user = Some(account);
                    e
                }
                4728 | 4732 | 4756 => {
                    let group = get("TargetUserName");
                    if !is_admin_group(&get("TargetSid"), &group) {
                        return None;
                    }
                    let member = Some(get("MemberName"))
                        .filter(|m| !m.is_empty() && m != "-")
                        .unwrap_or_else(|| get("MemberSid"));
                    let mut e = event(
                        l.ms,
                        "group-change",
                        true,
                        "high",
                        "Account added to administrators",
                        format!("{member} added to {group}"),
                    );
                    e.user = Some(get("SubjectUserName"));
                    e.target_user = Some(group);
                    e
                }
                _ => return None,
            };
            e.remote_address = ip;
            if let Some(p) = process {
                // Split on both separators: the parser is also tested on macOS and Linux.
                e.app = p.rsplit(['\\', '/']).next().map(str::to_string);
                e.app_path = Some(p);
            }
            e.raw = Some(format!("Event {}", l.id));
            Some(e)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sudo_success_and_failures() {
        let ok = parse_sudo(
            1,
            "  alice : TTY=ttys001 ; PWD=/Users/alice ; USER=root ; COMMAND=/usr/bin/id -u",
        )
        .unwrap();
        assert!(ok.success);
        assert_eq!(ok.user.as_deref(), Some("alice"));
        assert_eq!(ok.target_user.as_deref(), Some("root"));
        assert_eq!(ok.command.as_deref(), Some("/usr/bin/id -u"));
        assert_eq!(ok.title, "Command run as root");
        assert_eq!(ok.app.as_deref(), Some("Terminal (ttys001)"));

        let wrong = parse_sudo(2, "alice : 3 incorrect password attempts ; TTY=ttys001 ; PWD=/ ; USER=root ; COMMAND=/bin/ls").unwrap();
        assert!(!wrong.success);
        assert_eq!(wrong.severity, "medium");
        assert_eq!(wrong.title, "sudo: wrong password");

        let refused = parse_sudo(
            3,
            "bob : user NOT in sudoers ; TTY=pts/0 ; PWD=/home/bob ; USER=root ; COMMAND=/bin/sh",
        )
        .unwrap();
        assert_eq!(refused.severity, "high");

        // The macOS line seen when sudo can't prompt.
        let noprompt = parse_sudo(4, "  souayb : a password is required ; PWD=/Users/souayb/kuma ; USER=root ; COMMAND=/opt/homebrew/bin/mas update 497799835").unwrap();
        assert!(!noprompt.success);
        assert_eq!(noprompt.severity, "info");
        assert_eq!(
            noprompt.command.as_deref(),
            Some("/opt/homebrew/bin/mas update 497799835")
        );

        assert!(parse_sudo(5, "Reading config").is_none());
    }

    #[test]
    fn pkexec_su_and_sshd() {
        let p = parse_pkexec(1, "alice: Executing command [USER=root] [TTY=unknown] [CWD=/home/alice] [COMMAND=/usr/bin/tcpdump -i any]").unwrap();
        assert!(p.success);
        assert_eq!(p.command.as_deref(), Some("/usr/bin/tcpdump -i any"));
        let denied = parse_pkexec(2, "alice: Error executing command as another user: Not authorized [USER=root] [TTY=unknown] [CWD=/] [COMMAND=/bin/sh]").unwrap();
        assert!(!denied.success);

        let su = parse_su(1, "alice to root on /dev/ttys002").unwrap();
        assert!(su.success && su.severity == "medium");
        assert!(
            !parse_su(2, "BAD SU alice to root on /dev/ttys002")
                .unwrap()
                .success
        );
        let linux = parse_su(3, "(to root) alice on pts/1").unwrap();
        assert_eq!(
            (linux.user.as_deref(), linux.target_user.as_deref()),
            (Some("alice"), Some("root"))
        );
        assert!(
            !parse_su(4, "FAILED SU (to root) alice on pts/1")
                .unwrap()
                .success
        );
        assert!(parse_su(5, "pam_unix(su:session): session opened for user root").is_none());

        let ok = parse_sshd(
            1,
            "Accepted publickey for alice from 192.0.2.4 port 50122 ssh2: ED25519 SHA256:abc",
        )
        .unwrap();
        assert!(ok.success);
        assert_eq!(ok.remote_address.as_deref(), Some("192.0.2.4"));
        assert_eq!(ok.detail, "Signed in with publickey");
        let bad = parse_sshd(
            2,
            "Failed password for invalid user admin from 203.0.113.9 port 4242 ssh2",
        )
        .unwrap();
        assert_eq!(
            (bad.user.as_deref(), bad.remote_address.as_deref()),
            (Some("admin"), Some("203.0.113.9"))
        );
        let unknown = parse_sshd(3, "Invalid user test from 203.0.113.9 port 4242").unwrap();
        assert!(!unknown.success);
        assert!(parse_sshd(4, "Connection closed by 192.0.2.4 port 50122").is_none());
    }

    #[test]
    fn journal_lines() {
        let text = r#"{"__REALTIME_TIMESTAMP":"1764270000123456","_COMM":"sudo","MESSAGE":"alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/apt update"}
{"__REALTIME_TIMESTAMP":"1764270001000000","_COMM":"sudo","MESSAGE":"pam_unix(sudo:session): session opened for user root(uid=0) by alice(uid=1000)"}
{"__REALTIME_TIMESTAMP":"1764270002000000","_COMM":"sshd","MESSAGE":"Accepted password for bob from 198.51.100.7 port 2222 ssh2"}"#;
        let events = parse_journal(text);
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].at_ms, 1_764_270_000_123);
        assert_eq!(events[1].kind, "remote-login");
    }

    #[test]
    fn windows_security_events() {
        let text = r#"{"id":4624,"ms":1000,"f":{"TargetUserName":"alice","TargetDomainName":"PC","LogonType":"2","ElevatedToken":"%%1842","IpAddress":"127.0.0.1","ProcessName":"C:\\Windows\\System32\\svchost.exe"}}
{"id":4624,"ms":1001,"f":{"TargetUserName":"alice","TargetDomainName":"PC","LogonType":"2","ElevatedToken":"%%1843"}}
{"id":4624,"ms":1002,"f":{"TargetUserName":"SYSTEM","TargetDomainName":"NT AUTHORITY","LogonType":"5","ElevatedToken":"%%1842"}}
{"id":4624,"ms":1003,"f":{"TargetUserName":"admin","TargetDomainName":"PC","LogonType":"10","ElevatedToken":"%%1842","IpAddress":"203.0.113.5"}}
{"id":4625,"ms":1004,"f":{"TargetUserName":"administrator","TargetDomainName":"","LogonType":"3","IpAddress":"203.0.113.9"}}
{"id":4732,"ms":1005,"f":{"TargetUserName":"Administrators","TargetSid":"S-1-5-32-544","MemberName":"-","MemberSid":"S-1-5-21-1-2-3-1004","SubjectUserName":"alice"}}
{"id":4732,"ms":1006,"f":{"TargetUserName":"Remote Desktop Users","TargetSid":"S-1-5-32-555","MemberSid":"S-1-5-21-1-2-3-1004"}}
{"id":4648,"ms":1007,"f":{"SubjectUserName":"alice","SubjectDomainName":"PC","TargetUserName":"admin","TargetDomainName":"PC","ProcessName":"C:\\Windows\\System32\\runas.exe"}}"#;
        let events = parse_windows(text);
        let kinds: Vec<(&str, u64)> = events.iter().map(|e| (e.kind.as_str(), e.at_ms)).collect();
        assert_eq!(
            kinds,
            vec![
                ("sign-in", 1000),
                ("remote-login", 1003),
                ("remote-login", 1004),
                ("group-change", 1005),
                ("explicit-credentials", 1007)
            ]
        );
        assert_eq!(events[0].remote_address, None);
        assert_eq!(events[1].remote_address.as_deref(), Some("203.0.113.5"));
        assert!(!events[2].success);
        assert_eq!(events[3].severity, "high");
        assert_eq!(
            events[3].detail,
            "S-1-5-21-1-2-3-1004 added to Administrators"
        );
        assert_eq!(events[4].app.as_deref(), Some("runas.exe"));
    }

    #[test]
    fn merge_skips_duplicates() {
        let a = parse_sudo(5, "a : TTY=x ; USER=root ; COMMAND=/bin/ls").unwrap();
        let mut all = vec![a.clone()];
        merge(
            &mut all,
            vec![
                a,
                parse_sudo(3, "a : TTY=x ; USER=root ; COMMAND=/bin/pwd").unwrap(),
            ],
        );
        assert_eq!(all.iter().map(|e| e.at_ms).collect::<Vec<_>>(), vec![3, 5]);
    }
}
