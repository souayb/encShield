//! FaceLock (Advanced): locks the PC when the webcam sees a face that isn't an allowed person.
//! It is a local Python program (desktop/facelock/facelock.py) installed in a folder the user
//! chooses; this module runs its command line and returns the JSON object it prints. The
//! browser preview's counterpart is live/facelock.ts.

use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::Value;

/// The FaceLock commands the page may run; anything else (run, test, cameras) is refused.
const COMMANDS: &[&str] = &[
    "status",
    "events",
    "evaluate",
    "photo",
    "label",
    "enroll",
    "cameras",
    "person-remove",
    "person-rename",
    "model-add",
    "model-use",
    "model-remove",
    "set",
    "save-rules",
    "pause",
    "resume",
    "restart",
    "train",
    "apply-training",
    "reset-training",
];

/// The files "Update FaceLock" installs; the same list as live/facelock.ts.
const FILES: &[(&str, &str)] = &[
    ("metric_training.py", include_str!("../../facelock/metric_training.py")),
    ("facelock.py", include_str!("../../facelock/facelock.py")),
    ("install.ps1", include_str!("../../facelock/install.ps1")),
    (
        "uninstall.ps1",
        include_str!("../../facelock/uninstall.ps1"),
    ),
    (
        "emergency-stop.cmd",
        include_str!("../../facelock/emergency-stop.cmd"),
    ),
    (
        "requirements.txt",
        include_str!("../../facelock/requirements.txt"),
    ),
    // macOS: a LaunchAgent instead of a scheduled task, and a private Python environment.
    ("install.sh", include_str!("../../facelock/install.sh")),
    ("uninstall.sh", include_str!("../../facelock/uninstall.sh")),
    (
        "emergency-stop.command",
        include_str!("../../facelock/emergency-stop.command"),
    ),
];

/// The installer for this system and how to start it.
fn installer() -> (&'static str, &'static [&'static str], &'static str) {
    if cfg!(windows) {
        (
            "powershell.exe",
            &["-NoProfile", "-ExecutionPolicy", "Bypass", "-File"],
            "install.ps1",
        )
    } else {
        ("/bin/bash", &[], "install.sh")
    }
}

const PYTHON_HINT: &str = if cfg!(windows) {
    "Python isn't installed. FaceLock needs Python 3.12 (winget install Python.Python.3.12 --scope user)."
} else {
    "Python isn't installed. FaceLock needs Python 3.9 or later (xcode-select --install, or brew install python)."
};

fn check_folder(folder: &str) -> Result<PathBuf, String> {
    if folder.is_empty() {
        if let Some(home) = std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" }) {
            return Ok(Path::new(&home).join("FaceLock"));
        }
    }
    let path = PathBuf::from(folder);
    if !path.is_absolute() {
        return Err("Choose the FaceLock folder (a full path).".into());
    }
    Ok(path)
}

/// Where the installer put Python: install.ps1's per-user Python 3.12 on Windows, install.sh's
/// private environment in the FaceLock folder elsewhere; else whatever is on PATH.
fn python(folder: &Path) -> PathBuf {
    if cfg!(windows) {
        let local = std::env::var_os("LOCALAPPDATA").map(|d| {
            Path::new(&d)
                .join("Programs")
                .join("Python")
                .join("Python312")
                .join("python.exe")
        });
        return local
            .filter(|p| p.exists())
            .unwrap_or_else(|| PathBuf::from("python"));
    }
    let venv = folder.join(".venv").join("bin").join("python");
    if venv.exists() {
        venv
    } else {
        PathBuf::from("python3")
    }
}

/// FaceLock prints one JSON object as its last line; `ok: false` carries the reason.
pub fn parse_output(stdout: &str, stderr: &str) -> Result<Value, String> {
    let last = stdout.trim().lines().last().unwrap_or("");
    let value: Value = serde_json::from_str(last).map_err(|_| {
        if stderr.contains("invalid choice") {
            "OUTDATED: this folder has an older FaceLock. Use “Update FaceLock” first.".to_string()
        } else if stderr.contains("No module named") {
            format!(
                "FaceLock's Python packages are missing. Run {} in the FaceLock folder.",
                installer().2
            )
        } else {
            let detail = if stderr.trim().is_empty() {
                stdout.trim()
            } else {
                stderr.trim()
            };
            let tail: String = detail
                .chars()
                .rev()
                .take(400)
                .collect::<Vec<_>>()
                .into_iter()
                .rev()
                .collect();
            format!(
                "FaceLock failed: {}",
                if tail.is_empty() { "no output" } else { &tail }
            )
        }
    })?;
    if value["ok"].as_bool() != Some(true) {
        return Err(value["error"]
            .as_str()
            .unwrap_or("FaceLock failed")
            .to_string());
    }
    Ok(value)
}

/// Blocking: call from a worker thread.
pub fn run(folder: &str, args: &[String]) -> Result<Value, String> {
    let folder = check_folder(folder)?;
    if !args.first().is_some_and(|c| COMMANDS.contains(&c.as_str())) {
        return Err("Unknown FaceLock command".into());
    }
    let script = folder.join("facelock.py");
    if !script.exists() {
        return Err("MISSING: FaceLock isn't in this folder.".into());
    }
    let mut command = Command::new(python(&folder));
    command.arg(&script).args(args).current_dir(&folder);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        // No console window; the enrolment preview is a normal window and still shows.
        command.creation_flags(0x0800_0000);
    }
    // shortcut: no timeout (enrolling waits for the user, who can press Q); add one if a command ever hangs.
    let output = command.output().map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            PYTHON_HINT.to_string()
        } else {
            format!("Couldn't start FaceLock: {e}")
        }
    })?;
    parse_output(
        &String::from_utf8_lossy(&output.stdout),
        &String::from_utf8_lossy(&output.stderr),
    )
}

/// Copies this app's FaceLock scripts into the folder (the previous facelock.py is kept as .bak), then
/// runs its installer: Python packages, the two face models, and (once somebody is enrolled) the
/// start-at-sign-in task. Returns what the installer printed. Blocking.
pub fn update(folder: &str) -> Result<String, String> {
    let folder = check_folder(folder)?;
    std::fs::create_dir_all(&folder).map_err(|e| e.to_string())?;
    let current = folder.join("facelock.py");
    if current.exists() {
        std::fs::copy(&current, folder.join("facelock.py.bak")).map_err(|e| e.to_string())?;
    }
    for (name, content) in FILES {
        let path = folder.join(name);
        std::fs::write(&path, content).map_err(|e| e.to_string())?;
        #[cfg(unix)]
        if name.ends_with(".sh") || name.ends_with(".command") {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755))
                .map_err(|e| e.to_string())?;
        }
    }
    let (program, args, script) = installer();
    let mut command = Command::new(program);
    command
        .args(args)
        .arg(folder.join(script))
        .current_dir(&folder);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        command.creation_flags(0x0800_0000);
    }
    let output = command
        .output()
        .map_err(|e| format!("Couldn't start FaceLock's installer: {e}"))?;
    let text = format!(
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
    .trim()
    .to_string();
    if !output.status.success() {
        let tail: String = text
            .chars()
            .rev()
            .take(600)
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect();
        return Err(format!("FaceLock's installer failed: {tail}"));
    }
    Ok(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_the_last_line_and_surfaces_refusals() {
        assert_eq!(
            parse_output("warning\n{\"ok\": true, \"model\": \"sface\"}\n", "").unwrap()["model"],
            "sface"
        );
        assert_eq!(
            parse_output("{\"ok\": false, \"error\": \"No model named x.\"}", "").unwrap_err(),
            "No model named x."
        );
        assert!(
            parse_output("", "error: argument command: invalid choice: 'status'")
                .unwrap_err()
                .starts_with("OUTDATED")
        );
        assert!(parse_output("", "Traceback: boom")
            .unwrap_err()
            .contains("boom"));
    }

    #[test]
    fn refuses_other_commands_and_relative_folders() {
        assert!(run("FaceLock", &["status".into()]).is_err());
        let here = std::env::temp_dir();
        let here = here.to_str().unwrap();
        assert_eq!(
            run(here, &["run".into()]).unwrap_err(),
            "Unknown FaceLock command"
        );
        assert_eq!(run(here, &[]).unwrap_err(), "Unknown FaceLock command");
    }
}
