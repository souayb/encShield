//! macOS administrator-access history from the unified log. See `crate::admin_access`.
//!
//! Two narrow `log show` queries (a combined predicate is ~20× slower because it can't use
//! the log's indexes): the authorization daemon, and the `sudo`, `su` and `sshd` binaries.
//!
//! authd lines that matter, in the order they're logged:
//! - `UID 501 authenticated as user alice (UID 501) for right 'system.privilege.admin'`
//!   — a name and password (or Touch ID) were accepted in a system dialog.
//! - `Succeeded authorizing right 'R' by client '/path' [pid] for authorization created by '/app' [pid] …`
//!   — follows the line above; "created by" is the app that asked.
//! - `engine N: checkpw() returned -2; failed to authenticate user alice (uid 501).` — wrong password.
//! - `Failed to authorize right 'R' by client … created by '/app' [pid] (13,0) (-60006) …` — cancelled.

use std::collections::BTreeMap;
use std::time::Duration;

use super::run;
use super::sensors::parse_timestamp;
use crate::admin_access::{merge, now_ms, AdminEvent, INITIAL_HOURS};

const LOG_TIMEOUT: Duration = Duration::from_secs(90);
const AUTHD: &str = r#"subsystem == "com.apple.Authorization" AND category == "authd""#;
const SHELL_TOOLS: &str = r#"senderImagePath == "/usr/bin/sudo" OR senderImagePath == "/usr/bin/su" OR senderImagePath == "/usr/libexec/sshd-session" OR senderImagePath == "/usr/sbin/sshd""#;
/// A "Succeeded" line this soon after a password belongs to that password's dialog.
const PAIR_MS: u64 = 3_000;
/// macOS keeps an entered admin credential usable this long; use within it isn't "no prompt".
const REUSE_MS: u64 = 5 * 60_000;
/// Programs started by an approved prompt (an installer run with admin rights) use rights
/// right away without asking again; any prompt this recent covers them.
const FOLLOW_ON_MS: u64 = 60_000;

#[derive(Default)]
pub struct Monitor {
    pub events: Vec<AdminEvent>,
    pub loaded_since_ms: u64,
    /// Newest full timestamp read per query, for the next `--start` and to skip repeats.
    cursors: BTreeMap<&'static str, String>,
    parser: AuthdParser,
}

impl Monitor {
    pub fn refresh(&mut self) -> Result<(), String> {
        if self.cursors.is_empty() {
            self.loaded_since_ms = now_ms().saturating_sub(u64::from(INITIAL_HOURS) * 3_600_000);
        }
        let mut errors = Vec::new();
        for (key, predicate) in [("authd", AUTHD), ("tools", SHELL_TOOLS)] {
            match self.read(key, predicate) {
                Ok(fresh) => merge(&mut self.events, fresh),
                Err(e) => errors.push(e),
            }
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors.join("; "))
        }
    }

    fn read(&mut self, key: &'static str, predicate: &str) -> Result<Vec<AdminEvent>, String> {
        let before = local_stamp_now();
        let window: Vec<String> = match self.cursors.get(key) {
            None => vec!["--last".into(), format!("{INITIAL_HOURS}h")],
            Some(stamp) => vec![
                "--start".into(),
                stamp.get(..19).unwrap_or(stamp).to_string(),
            ],
        };
        let mut args: Vec<&str> = vec!["show"];
        args.extend(window.iter().map(String::as_str));
        args.extend(["--style", "ndjson", "--predicate", predicate]);
        let out = run("/usr/bin/log", &args, LOG_TIMEOUT)?;
        let seen = self.cursors.get(key).cloned();
        let lines: Vec<LogLine> = parse_lines(&out.stdout)
            .into_iter()
            .filter(|l| seen.as_ref().is_none_or(|s| l.stamp > *s))
            .collect();
        match lines.last() {
            Some(last) => {
                self.cursors.insert(key, last.stamp.clone());
            }
            None => {
                self.cursors.entry(key).or_insert(before);
            }
        }
        Ok(if key == "authd" {
            self.parser.feed(&lines)
        } else {
            lines.iter().filter_map(tool_event).collect()
        })
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct LogLine {
    /// Full `log` timestamp (`2026-11-28 00:41:07.123456+0100`); sorts in time order.
    pub stamp: String,
    pub ms: u64,
    pub sender: String,
    pub message: String,
}

#[derive(serde::Deserialize)]
struct RawLine {
    timestamp: String,
    #[serde(rename = "eventMessage", default)]
    event_message: String,
    #[serde(rename = "senderImagePath", default)]
    sender_image_path: String,
}

pub fn parse_lines(text: &str) -> Vec<LogLine> {
    text.lines()
        .filter_map(|l| serde_json::from_str::<RawLine>(l.trim()).ok())
        .filter_map(|r| {
            Some(LogLine {
                ms: parse_timestamp(&r.timestamp)?,
                stamp: r.timestamp,
                sender: r.sender_image_path,
                message: r.event_message,
            })
        })
        .collect()
}

fn tool_event(l: &LogLine) -> Option<AdminEvent> {
    use crate::admin_access::{parse_sshd, parse_su, parse_sudo};
    match l.sender.rsplit('/').next().unwrap_or_default() {
        "sudo" => parse_sudo(l.ms, &l.message),
        "su" => parse_su(l.ms, &l.message),
        "sshd" | "sshd-session" => parse_sshd(l.ms, &l.message),
        _ => None,
    }
}

/// Pairs authd lines into events. Keeps recent prompts across refreshes.
#[derive(Default)]
pub struct AuthdParser {
    /// (time, app path) of recent successful prompts, for "reused, not a new prompt".
    recent_prompts: Vec<(u64, String)>,
}

impl AuthdParser {
    pub fn feed(&mut self, lines: &[LogLine]) -> Vec<AdminEvent> {
        let mut out: Vec<AdminEvent> = Vec::new();
        // Index into `out` of a prompt still waiting for its "Succeeded" line.
        let mut waiting: Option<usize> = None;
        for l in lines {
            let m = l.message.as_str();
            if let Some((user, right)) = parse_authenticated(m) {
                if right.starts_with("system.login.") {
                    continue; // signing in or unlocking the screen
                }
                let mut e = base(
                    l.ms,
                    "prompt",
                    true,
                    "info",
                    "Administrator password entered",
                    &right,
                );
                e.user = Some(user);
                out.push(e);
                waiting = Some(out.len() - 1);
            } else if let Some(g) = parse_grant(m) {
                if let Some(i) = waiting.filter(|&i| {
                    out[i].raw.as_deref() == Some(g.right.as_str())
                        && l.ms.saturating_sub(out[i].at_ms) <= PAIR_MS
                }) {
                    set_app(&mut out[i], &g.creator);
                    self.recent_prompts.push((l.ms, g.creator.clone()));
                    waiting = None;
                    continue;
                }
                let recently_prompted = self.recent_prompts.iter().any(|(t, app)| {
                    let age = l.ms.saturating_sub(*t);
                    age <= FOLLOW_ON_MS || (*app == g.creator && age <= REUSE_MS)
                });
                if g.success && needs_admin(&g.right) && !is_apple(&g.creator) && !recently_prompted
                {
                    let mut e = base(
                        l.ms,
                        "no-prompt",
                        true,
                        "medium",
                        "Admin right used without a password prompt",
                        &g.right,
                    );
                    set_app(&mut e, &g.creator);
                    out.push(e);
                } else if !g.success && !g.right.starts_with("system.login.") {
                    match g.code {
                        -60006 => {
                            let mut e = base(
                                l.ms,
                                "prompt",
                                false,
                                "info",
                                "Administrator prompt cancelled",
                                &g.right,
                            );
                            set_app(&mut e, &g.creator);
                            out.push(e);
                        }
                        -60005 => {
                            // Attach to the wrong-password event just logged, if any.
                            if let Some(e) = out.iter_mut().rev().find(|e| {
                                e.kind == "prompt"
                                    && !e.success
                                    && e.app.is_none()
                                    && l.ms.saturating_sub(e.at_ms) <= 120_000
                            }) {
                                e.detail = action(&g.right);
                                e.raw = Some(g.right.clone());
                                set_app(e, &g.creator);
                            }
                        }
                        _ => {}
                    }
                }
            } else if let Some(user) = parse_checkpw_failure(m) {
                let mut e = base(
                    l.ms,
                    "prompt",
                    false,
                    "medium",
                    "Wrong administrator password",
                    "",
                );
                e.detail = "A password dialog was answered with the wrong password".into();
                e.raw = None;
                e.user = Some(user);
                out.push(e);
            }
        }
        let newest = lines.last().map_or(0, |l| l.ms);
        self.recent_prompts
            .retain(|(t, _)| newest.saturating_sub(*t) <= REUSE_MS);
        out
    }
}

fn base(
    ms: u64,
    kind: &str,
    success: bool,
    severity: &str,
    title: &str,
    right: &str,
) -> AdminEvent {
    AdminEvent {
        at_ms: ms,
        kind: kind.into(),
        success,
        severity: severity.into(),
        title: title.into(),
        detail: action(right),
        user: None,
        target_user: None,
        app: None,
        app_path: None,
        command: None,
        remote_address: None,
        raw: Some(right.to_string()).filter(|r| !r.is_empty()),
    }
}

fn set_app(e: &mut AdminEvent, path: &str) {
    e.app = Some(app_name(path));
    e.app_path = Some(path.to_string());
}

/// `/Applications/Foo.app/Contents/MacOS/Foo` → `Foo`; `/usr/bin/osascript` → `osascript`;
/// `/System/Library/…/SecurityPrivacyExtension.appex` → `System Settings`.
pub fn app_name(path: &str) -> String {
    if path.contains("SecurityPrivacyExtension")
        || path.contains("/System Settings.app")
        || path.contains("writeconfig.xpc")
    {
        return "System Settings".into();
    }
    if let Some(bundle) = path.split('/').find(|p| p.ends_with(".app")) {
        return bundle.trim_end_matches(".app").to_string();
    }
    path.rsplit('/').next().unwrap_or(path).to_string()
}

/// Ships with macOS: these ask for rights all day on their own (MDM, updates, installers).
fn is_apple(path: &str) -> bool {
    ["/System/", "/usr/", "/bin/", "/sbin/", "/Library/Apple/"]
        .iter()
        .any(|p| path.starts_with(p))
}

/// Rights that normally need an administrator's password.
fn needs_admin(right: &str) -> bool {
    !right.ends_with(".standard-user")
        && (right == "system.privilege.admin"
            || right.starts_with("system.preferences")
            || right.starts_with("config.")
            || right == "system.services.directory.configure"
            || right == "com.apple.ServiceManagement.daemons.modify"
            || right == "com.apple.ServiceManagement.blesshelper"
            || right == "system.install.software"
            || right == "system.install.root.admin")
}

/// An authorization right in plain words.
pub fn action(right: &str) -> String {
    let text = match right {
        "" => return String::new(),
        "system.privilege.admin" => "Run a program with administrator privileges",
        "system.preferences.security" => "Change Privacy & Security settings",
        "system.preferences.accounts" => "Change Users & Groups settings",
        "system.preferences.network" | "system.services.systemconfiguration.network" => {
            "Change network settings"
        }
        "system.preferences.sharing" => "Change Sharing settings",
        "system.preferences.datetime" => "Change date and time settings",
        "system.preferences.printing" => "Change printer settings",
        "system.preferences.startupdisk" => "Change the startup disk",
        "system.preferences.energysaver" => "Change energy settings",
        "system.preferences.softwareupdate" | "com.apple.SoftwareUpdate.modify-settings" => {
            "Change Software Update settings"
        }
        "system.services.directory.configure" => "Change users, groups or directory settings",
        "config.modify.system.privilege.taskport.debug"
        | "system.privilege.taskport"
        | "system.privilege.taskport.debug" => "Allow developer tools to inspect other apps",
        "com.apple.ServiceManagement.daemons.modify"
        | "com.apple.ServiceManagement.blesshelper" => {
            "Install or change a background system service"
        }
        "system.install.apple-software" | "system.install.apple-software.standard-user" => {
            "Install Apple software"
        }
        "system.install.app-store-software" | "system.install.app-store-software.standard-user" => {
            "Install an App Store app"
        }
        "system.install.apple-config-data" => "Install Apple configuration data",
        "system.install.software"
        | "system.install.root.admin"
        | "system.install.software.iap"
        | "system.install.software.mdm-provided" => "Install software",
        "system.csfde.requestpassword" | "com.apple.DiskManagement.reserveKEK" => {
            "Change FileVault"
        }
        r if r.starts_with("com.apple.DiskManagement") => "Change disks or volumes",
        r if r.starts_with("system.preferences") => "Unlock System Settings",
        r if r.starts_with("config.modify.") => "Change a system security rule",
        r => return format!("Use \u{201c}{r}\u{201d}"),
    };
    text.to_string()
}

/// `UID 501 authenticated as user alice (UID 501) for right 'system.privilege.admin'` → (user, right).
pub fn parse_authenticated(m: &str) -> Option<(String, String)> {
    let rest = m.strip_prefix("UID ")?;
    let (_, rest) = rest.split_once(" authenticated as user ")?;
    let user = rest.split(" (UID").next()?.trim().to_string();
    let right = rest
        .split("for right '")
        .nth(1)?
        .split('\'')
        .next()?
        .to_string();
    Some((user, right))
}

pub struct Grant {
    pub success: bool,
    pub right: String,
    pub creator: String,
    /// OSStatus for failures (-60005 denied, -60006 cancelled), 0 for success.
    pub code: i32,
}

/// `Succeeded authorizing right 'R' by client 'C' [1] for authorization created by 'A' [2] (13,0) (engine 7)`
/// `Failed to authorize right 'R' by client 'C' [1] for authorization created by 'A' [2] (13,0) (-60006) (engine 7)`
pub fn parse_grant(m: &str) -> Option<Grant> {
    let (success, rest) = if let Some(r) = m.strip_prefix("Succeeded authorizing right '") {
        (true, r)
    } else {
        (false, m.strip_prefix("Failed to authorize right '")?)
    };
    let (right, rest) = rest.split_once('\'')?;
    let creator = rest
        .split("created by '")
        .nth(1)?
        .split('\'')
        .next()?
        .to_string();
    let code = if success {
        0
    } else {
        // The status is the last "(...)" before "(engine".
        let before = rest.split(" (engine").next()?;
        before
            .rsplit('(')
            .next()?
            .trim_end_matches(')')
            .parse()
            .ok()?
    };
    Some(Grant {
        success,
        right: right.to_string(),
        creator,
        code,
    })
}

/// `engine 9: checkpw() returned -2; failed to authenticate user alice (uid 501).` → user.
pub fn parse_checkpw_failure(m: &str) -> Option<String> {
    let rest = m.split("failed to authenticate user ").nth(1)?;
    Some(rest.split(" (uid").next()?.trim().to_string())
}

/// Local wall-clock time for `log show --start`, from `date` (no time-zone library here).
fn local_stamp_now() -> String {
    run("/bin/date", &["+%Y-%m-%d %H:%M:%S"], Duration::from_secs(5))
        .map(|o| o.stdout.trim().to_string())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn line(stamp: &str, message: &str) -> String {
        serde_json::json!({ "timestamp": stamp, "eventMessage": message, "senderImagePath": "/System/Library/authd" }).to_string()
    }

    #[test]
    fn prompt_is_paired_with_the_app_that_asked() {
        let text = [
            line("2026-11-28 00:41:07.100000+0100", "UID 501 authenticated as user alice (UID 501) for right 'system.privilege.admin'"),
            line("2026-11-28 00:41:07.120000+0100", "Succeeded authorizing right 'system.privilege.admin' by client '/usr/bin/osascript' [38149] for authorization created by '/usr/bin/osascript' [38149] (13,0) (engine 772)"),
            line("2026-11-28 00:41:07.130000+0100", "Succeeded authorizing right 'system.privilege.admin' by client '/System/Library/Frameworks/Security.framework/authtrampoline' [38444] for authorization created by '/usr/bin/osascript' [38149] (13,0) (engine 773)"),
            line("2026-11-28 00:50:00.000000+0100", "UID 0 authenticated as user alice (UID 501) for right 'system.login.screensaver'"),
            line("2026-11-28 01:00:00.000000+0100", "Succeeded authorizing right 'system.privilege.admin' by client '/usr/libexec/mdmclient' [1] for authorization created by '/usr/libexec/mdmclient' [1] (13,0) (engine 9)"),
        ]
        .join("\n");
        let events = AuthdParser::default().feed(&parse_lines(&text));
        assert_eq!(events.len(), 1, "{events:?}");
        let e = &events[0];
        assert_eq!(e.kind, "prompt");
        assert_eq!(e.user.as_deref(), Some("alice"));
        assert_eq!(e.app.as_deref(), Some("osascript"));
        assert_eq!(e.detail, "Run a program with administrator privileges");
        assert_eq!(
            e.at_ms,
            parse_timestamp("2026-11-28 00:41:07.100000+0100").unwrap()
        );
    }

    #[test]
    fn third_party_use_without_a_prompt_is_flagged_unless_just_prompted() {
        let grant = |stamp: &str| {
            line(stamp, "Succeeded authorizing right 'system.privilege.admin' by client '/Applications/Tool.app/Contents/MacOS/Tool' [5] for authorization created by '/Applications/Tool.app/Contents/MacOS/Tool' [5] (13,0) (engine 1)")
        };
        let text = [
            grant("2026-11-28 10:00:00.000000+0100"),
            line("2026-11-28 11:00:00.000000+0100", "UID 501 authenticated as user alice (UID 501) for right 'system.privilege.admin'"),
            grant("2026-11-28 11:00:00.500000+0100"),
            grant("2026-11-28 11:02:00.000000+0100"),
            // Started by an approved prompt for another app a moment ago.
            line("2026-11-28 12:00:00.000000+0100", "UID 501 authenticated as user alice (UID 501) for right 'system.privilege.admin'"),
            line("2026-11-28 12:00:00.010000+0100", "Succeeded authorizing right 'system.privilege.admin' by client '/usr/bin/osascript' [7] for authorization created by '/usr/bin/osascript' [7] (13,0) (engine 2)"),
            line("2026-11-28 12:00:01.000000+0100", "Succeeded authorizing right 'system.install.software' by client '/Applications/Other.app/Contents/MacOS/Other' [8] for authorization created by '/Applications/Other.app/Contents/MacOS/Other' [8] (3,0) (engine 3)"),
        ]
        .join("\n");
        let events = AuthdParser::default().feed(&parse_lines(&text));
        let kinds: Vec<&str> = events.iter().map(|e| e.kind.as_str()).collect();
        assert_eq!(kinds, vec!["no-prompt", "prompt", "prompt"]);
        assert_eq!(events[0].app.as_deref(), Some("Tool"));
        assert_eq!(events[0].severity, "medium");
    }

    #[test]
    fn wrong_password_and_cancel() {
        let text = [
            line("2026-11-28 12:00:00.000000+0100", "engine 9: checkpw() returned -2; failed to authenticate user alice (uid 501)."),
            line("2026-11-28 12:00:01.000000+0100", "Failed to authorize right 'system.preferences.security' by client '/x' [1] for authorization created by '/System/Library/ExtensionKit/Extensions/SecurityPrivacyExtension.appex/Contents/MacOS/SecurityPrivacyExtension' [2] (13,0) (-60005) (engine 9)"),
            line("2026-11-28 12:05:00.000000+0100", "Failed to authorize right 'system.install.software' by client '/x' [1] for authorization created by '/System/Library/CoreServices/Installer.app/Contents/MacOS/Installer' [3] (13,0) (-60006) (engine 10)"),
        ]
        .join("\n");
        let events = AuthdParser::default().feed(&parse_lines(&text));
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].title, "Wrong administrator password");
        assert_eq!(events[0].app.as_deref(), Some("System Settings"));
        assert_eq!(events[0].detail, "Change Privacy & Security settings");
        assert_eq!(events[1].title, "Administrator prompt cancelled");
        assert_eq!(events[1].app.as_deref(), Some("Installer"));
    }

    #[test]
    fn grant_parsing() {
        let g = parse_grant("Failed to authorize right 'a.b' by client '/c' [1] for authorization created by '/d e/f' [2] (13,0) (-60006) (engine 4)").unwrap();
        assert_eq!(
            (g.success, g.right.as_str(), g.creator.as_str(), g.code),
            (false, "a.b", "/d e/f", -60006)
        );
        assert!(parse_grant(
            "Validating shared credential alice (501) for system.install.software (engine 1)"
        )
        .is_none());
        assert_eq!(
            action("com.example.custom"),
            "Use \u{201c}com.example.custom\u{201d}"
        );
    }
}
