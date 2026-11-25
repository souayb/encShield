//! Extra system pages: installed programs (with uninstall), device drivers, and
//! CPU frequency / thermal / power-plan readings (macOS: `crate::macos::advanced`, Linux: `crate::linux::power`). The read probes return the
//! script's JSON as-is; the frontend normalizes PowerShell's one-or-many arrays.

use std::time::Duration;

use serde_json::Value;

use crate::powershell;

const INSTALLED_APPS_SCRIPT: &str = include_str!("../scripts/installed-apps.ps1");
const DRIVERS_SCRIPT: &str = include_str!("../scripts/drivers.ps1");
const POWER_SCRIPT: &str = include_str!("../scripts/power.ps1");
const UNINSTALL_SCRIPT: &str = include_str!("../scripts/uninstall-app.ps1");

/// Starting an uninstaller returns at once; this only bounds a hung PowerShell.
const UNINSTALL_TIMEOUT: Duration = Duration::from_secs(60);

fn probe(script: &str) -> Result<Value, String> {
    let output = powershell::run_script(script, &[], powershell::DEFAULT_TIMEOUT)?;
    parse_probe(&output)
}

pub fn parse_probe(output: &str) -> Result<Value, String> {
    serde_json::from_str(output.trim()).map_err(|e| format!("Could not parse probe output: {e}"))
}

pub fn list_installed_apps() -> Result<Value, String> {
    if std::env::consts::OS == "macos" {
        return crate::macos::advanced::list_installed_apps();
    }
    probe(INSTALLED_APPS_SCRIPT)
}

pub fn list_drivers() -> Result<Value, String> {
    if std::env::consts::OS == "macos" {
        return crate::macos::advanced::list_drivers();
    }
    probe(DRIVERS_SCRIPT)
}

pub fn get_power_info() -> Result<Value, String> {
    if std::env::consts::OS == "macos" {
        return crate::macos::advanced::get_power_info();
    }
    if std::env::consts::OS == "linux" {
        return crate::linux::power::get_power_info();
    }
    probe(POWER_SCRIPT)
}

/// `id` is `"<root>|<key>"` from `list_installed_apps`. It reaches the script
/// only through the environment, and the script resolves it against a fixed
/// set of Uninstall roots, rejecting any key name containing a path separator.
pub fn uninstall_app(id: &str) -> Result<(), String> {
    if std::env::consts::OS == "macos" {
        return crate::macos::advanced::uninstall_app(id);
    }
    if !is_valid_app_id(id) {
        return Err("Unknown program".into());
    }
    let output = powershell::run_script(UNINSTALL_SCRIPT, &[("ENC_ID", id)], UNINSTALL_TIMEOUT)?;
    match output.trim() {
        "ok" => Ok(()),
        "" => Err("Could not start the uninstaller".into()),
        message => Err(message.to_string()),
    }
}

/// Same rule as uninstall-app.ps1, checked here first so a bad id never starts PowerShell.
pub fn is_valid_app_id(id: &str) -> bool {
    match id.split_once('|') {
        Some((root, name)) => {
            matches!(root, "hklm64" | "hklm32" | "hkcu")
                && !name.is_empty()
                && name != "."
                && name != ".."
                && !name.contains(['\\', '/'])
        }
        None => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn app_ids_stay_inside_the_uninstall_roots() {
        assert!(is_valid_app_id("hklm64|7-Zip"));
        assert!(is_valid_app_id("hkcu|{A1B2-C3}"));
        assert!(is_valid_app_id("hklm32|Some App 1.2"));
        assert!(!is_valid_app_id("hklm64|"));
        assert!(!is_valid_app_id("hklm64|.."));
        assert!(!is_valid_app_id("hklm64|."));
        assert!(!is_valid_app_id(r"hklm64|a\..\..\Run"));
        assert!(!is_valid_app_id("hkcu|a/b"));
        assert!(!is_valid_app_id("HKLM|7-Zip"));
        assert!(!is_valid_app_id("7-Zip"));
    }

    #[test]
    fn probe_output_is_parsed_as_json() {
        let v = parse_probe(" {\"isAdmin\":false,\"apps\":[{\"id\":\"hkcu|x\"}]}\r\n").unwrap();
        assert_eq!(v["apps"][0]["id"], "hkcu|x");
        assert!(parse_probe("not json").is_err());
    }
}
