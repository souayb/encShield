//! macOS capture: `tcpdump` run through the standard "enter your password"
//! administrator prompt (`osascript … with administrator privileges`).

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use super::CAPTURE_PORTS;

pub fn capture(dir: &Path, seconds: u32) -> Result<(PathBuf, Option<String>), String> {
    let interface = default_interface().unwrap_or_else(|| "en0".to_string());
    let file = dir.join("capture.pcap");
    let script = build_osascript(&interface, &file, seconds)?;

    let mut child = Command::new("/usr/bin/osascript")
        .arg("-e")
        .arg(&script)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("Couldn't start osascript: {e}"))?;

    // The password prompt can sit open; give the person time to answer, but not forever.
    let limit = Duration::from_secs(u64::from(seconds) + 180);
    let started = Instant::now();
    let status = loop {
        match child.try_wait().map_err(|e| e.to_string())? {
            Some(status) => break status,
            None if started.elapsed() > limit => {
                let _ = child.kill();
                let _ = child.wait();
                return Err("Timed out waiting for the capture".into());
            }
            None => std::thread::sleep(Duration::from_millis(100)),
        }
    };
    if !status.success() {
        let mut stderr = String::new();
        if let Some(mut pipe) = child.stderr.take() {
            use std::io::Read;
            let _ = pipe.read_to_string(&mut stderr);
        }
        return Err(explain_failure(&stderr));
    }
    if !file.exists() {
        return Err("tcpdump produced no capture file. Check that the network interface is up.".into());
    }
    Ok((file, Some(interface)))
}

fn explain_failure(stderr: &str) -> String {
    if stderr.contains("-128") || stderr.to_lowercase().contains("user canceled") {
        "Permission was declined, so nothing was captured.".into()
    } else {
        format!("Capture failed: {}", stderr.trim())
    }
}

/// Builds the AppleScript. Everything interpolated into the shell command is
/// validated first, since it runs as root.
pub fn build_osascript(interface: &str, file: &Path, seconds: u32) -> Result<String, String> {
    if interface.is_empty() || !interface.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '-') {
        return Err(format!("Unexpected network interface name: {interface}"));
    }
    let path = file.to_str().ok_or("The temporary folder path isn't valid text")?;
    if !path.chars().all(|c| c.is_ascii_alphanumeric() || "/._-".contains(c)) {
        return Err("The temporary folder path has unusual characters; refusing to run a privileged command with it".into());
    }
    let filter = CAPTURE_PORTS.iter().map(|p| format!("port {p}")).collect::<Vec<_>>().join(" or ");
    // -G/-W 1 makes tcpdump stop by itself after `seconds`; no `timeout` binary on macOS.
    let shell = format!(
        "/usr/sbin/tcpdump -i {interface} -n -s {snap} -G {seconds} -W 1 -w '{path}' '{filter}' >/dev/null 2>&1; /bin/chmod 644 '{path}'",
        snap = super::SNAP_LEN
    );
    Ok(format!(
        "with timeout of {limit} seconds\n\
         do shell script \"{shell}\" with prompt \"Desktop Analyser wants to record which servers and domain names your connection reveals for {seconds} seconds. Nothing is kept except a summary.\" with administrator privileges\n\
         end timeout",
        limit = seconds + 240,
    ))
}

/// Reads the interface of the default route from `route -n get default`.
pub fn parse_default_interface(route_output: &str) -> Option<String> {
    route_output.lines().find_map(|line| line.trim().strip_prefix("interface:")).map(|v| v.trim().to_string()).filter(|v| !v.is_empty())
}

fn default_interface() -> Option<String> {
    let out = Command::new("/sbin/route").args(["-n", "get", "default"]).output().ok()?;
    parse_default_interface(&String::from_utf8_lossy(&out.stdout))
}
