//! Programs launchd starts for this Mac: per-user and all-users LaunchAgents
//! (run at sign-in) and LaunchDaemons (run at boot). Apple's own items under
//! /System are left out; they're protected by SIP anyway.
//!
//! Enable/disable uses `launchctl enable|disable`, the same override macOS
//! keeps for its own Login Items settings. The plist and the program are
//! never modified or deleted, so it's always reversible. Like the Windows
//! version, a change applies from the next sign-in or restart.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use super::{current_uid, is_admin_user, run, PROBE_TIMEOUT};
use crate::startup::{StartupEntry, StartupReport};

struct Source {
    id: &'static str,
    dir: PathBuf,
    location: &'static str,
    scope: &'static str,
    /// launchd domain: agents run in the user's GUI session, daemons system-wide.
    system_domain: bool,
}

fn sources() -> Vec<Source> {
    let mut list = Vec::new();
    if let Some(home) = dirs::home_dir() {
        list.push(Source {
            id: "user-agent",
            dir: home.join("Library/LaunchAgents"),
            location: "~/Library/LaunchAgents",
            scope: "user",
            system_domain: false,
        });
    }
    list.push(Source {
        id: "agent",
        dir: PathBuf::from("/Library/LaunchAgents"),
        location: "/Library/LaunchAgents",
        scope: "machine",
        system_domain: false,
    });
    list.push(Source {
        id: "daemon",
        dir: PathBuf::from("/Library/LaunchDaemons"),
        location: "/Library/LaunchDaemons",
        scope: "machine",
        system_domain: true,
    });
    list
}

pub struct LaunchItem {
    pub label: String,
    pub command: String,
    pub disabled_in_plist: bool,
}

pub fn read_launch_plist(path: &Path) -> Option<LaunchItem> {
    let value = plist::Value::from_file(path).ok()?;
    let dict = value.as_dictionary()?;
    let label = dict
        .get("Label")
        .and_then(|v| v.as_string())
        .map(str::to_string)
        .or_else(|| path.file_stem().map(|s| s.to_string_lossy().to_string()))?;
    let args: Vec<String> = dict
        .get("ProgramArguments")
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_string())
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    let program = dict
        .get("Program")
        .and_then(|v| v.as_string())
        .map(str::to_string);
    let command = match (program, args.is_empty()) {
        (Some(p), true) => p,
        (Some(p), false) => std::iter::once(quote(&p))
            .chain(args.iter().skip(1).map(|a| quote(a)))
            .collect::<Vec<_>>()
            .join(" "),
        (None, true) => "(no program set: this item launches nothing)".to_string(),
        (None, false) => args.iter().map(|a| quote(a)).collect::<Vec<_>>().join(" "),
    };
    let disabled_in_plist = dict
        .get("Disabled")
        .and_then(|v| v.as_boolean())
        .unwrap_or(false);
    Some(LaunchItem {
        label,
        command,
        disabled_in_plist,
    })
}

fn quote(arg: &str) -> String {
    if arg.contains(' ') {
        format!("\"{arg}\"")
    } else {
        arg.to_string()
    }
}

/// Parses `launchctl print-disabled <domain>`: `"com.example.agent" => disabled`
/// (older macOS prints `=> true`). Returns label → disabled.
pub fn parse_print_disabled(text: &str) -> HashMap<String, bool> {
    text.lines()
        .filter_map(|line| {
            let (label, state) = line.trim().split_once("=>")?;
            let label = label.trim().trim_matches('"');
            let disabled = match state.trim() {
                "disabled" | "true" => true,
                "enabled" | "false" => false,
                _ => return None,
            };
            Some((label.to_string(), disabled))
        })
        .collect()
}

fn overrides(domain: &str) -> HashMap<String, bool> {
    run("/bin/launchctl", &["print-disabled", domain], PROBE_TIMEOUT)
        .map(|o| parse_print_disabled(&o.stdout))
        .unwrap_or_default()
}

pub fn list() -> Result<StartupReport, String> {
    let uid = current_uid().ok_or("Couldn't determine the current user id")?;
    let gui = overrides(&format!("gui/{uid}"));
    let system = overrides("system");
    let is_admin = is_admin_user();

    let mut entries = Vec::new();
    for source in sources() {
        let Ok(dir) = std::fs::read_dir(&source.dir) else {
            continue;
        };
        for file in dir.flatten() {
            let path = file.path();
            if path.extension().and_then(|e| e.to_str()) != Some("plist") {
                continue;
            }
            let Some(item) = read_launch_plist(&path) else {
                continue;
            };
            let override_map = if source.system_domain { &system } else { &gui };
            let enabled = override_map
                .get(&item.label)
                .map(|disabled| !disabled)
                .unwrap_or(!item.disabled_in_plist);
            entries.push(StartupEntry {
                id: format!("{}|{}", source.id, item.label),
                source: source.id.into(),
                name: item.label,
                command: item.command,
                location: source.location.into(),
                scope: source.scope.into(),
                enabled,
                // Agents are toggled in the user's own launchd domain; daemons
                // go through the macOS administrator password prompt.
                can_toggle: !source.system_domain || is_admin,
            });
        }
    }
    entries.sort_by_key(|e| e.name.to_lowercase());
    Ok(StartupReport {
        supported: true,
        is_admin,
        entries,
    })
}

/// launchd labels are reverse-DNS style; anything else is refused before it
/// reaches a (possibly privileged) command.
pub fn valid_label(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= 255
        && label
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "._-@".contains(c))
}

pub fn set_enabled(id: &str, enabled: bool) -> Result<(), String> {
    // Re-list rather than trusting the id: only an item that exists right now can be changed.
    let report = list()?;
    let entry = report
        .entries
        .iter()
        .find(|e| e.id == id)
        .ok_or("Startup entry not found — rescan and try again")?;
    if !entry.can_toggle {
        return Err("Changing system-wide launch daemons needs an administrator account".into());
    }
    if !valid_label(&entry.name) {
        return Err(format!(
            "Refusing to change an item with an unusual label: {}",
            entry.name
        ));
    }
    let verb = if enabled { "enable" } else { "disable" };

    if entry.source == "daemon" {
        let shell = format!("/bin/launchctl {verb} 'system/{}'", entry.name);
        let script = format!(
            "do shell script \"{shell}\" with prompt \"EncShield wants to {verb} the startup item {}.\" with administrator privileges",
            entry.name
        );
        let out = run(
            "/usr/bin/osascript",
            &["-e", &script],
            std::time::Duration::from_secs(300),
        )?;
        return match out.code {
            0 => Ok(()),
            _ if out.stderr.contains("-128") => {
                Err("Permission was declined, so nothing was changed.".into())
            }
            _ => Err(format!("launchctl failed: {}", out.stderr.trim())),
        };
    }

    let uid = current_uid().ok_or("Couldn't determine the current user id")?;
    let target = format!("gui/{uid}/{}", entry.name);
    let out = run("/bin/launchctl", &[verb, &target], PROBE_TIMEOUT)?;
    if out.code == 0 {
        Ok(())
    } else {
        Err(format!(
            "launchctl {verb} failed: {}",
            format!("{}{}", out.stdout, out.stderr).trim()
        ))
    }
}
