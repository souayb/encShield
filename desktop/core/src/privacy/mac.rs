//! macOS capture: `tcpdump` run through the standard "enter your password"
//! administrator prompt (`osascript … with administrator privileges`).
//!
//! Virtual machines on vmnet's shared network (UTM and others) reach the internet through a
//! `bridge1xx` switch and the kernel's NAT. On the default interface their traffic is mixed into
//! the Mac's own after NAT, so each bridge is recorded too (same prompt, in parallel), where every
//! packet still carries the VM's own address.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use super::CAPTURE_PORTS;

/// Returns the default interface's capture and its name, and one capture per VM bridge.
pub fn capture(
    dir: &Path,
    seconds: u32,
) -> Result<(PathBuf, Option<String>, Vec<PathBuf>), String> {
    let interface = default_interface().unwrap_or_else(|| "en0".to_string());
    let file = dir.join("capture.pcap");
    let mut targets = vec![(interface.clone(), file.clone())];
    for bridge in crate::macos::vms::bridge_names() {
        let path = dir.join(format!("vm-{bridge}.pcap"));
        targets.push((bridge, path));
    }
    let script = build_osascript(&targets, seconds)?;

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
        return Err(
            "tcpdump produced no capture file. Check that the network interface is up.".into(),
        );
    }
    let vm_files = targets
        .into_iter()
        .skip(1)
        .map(|(_, path)| path)
        .filter(|path| path.exists())
        .collect();
    Ok((file, Some(interface), vm_files))
}

fn explain_failure(stderr: &str) -> String {
    if stderr.contains("-128") || stderr.to_lowercase().contains("user canceled") {
        "Permission was declined, so nothing was captured.".into()
    } else {
        format!("Capture failed: {}", stderr.trim())
    }
}

/// Builds the AppleScript for one `tcpdump` per (interface, file), run in parallel. Everything
/// interpolated into the shell command is validated first, since it runs as root.
pub fn build_osascript(targets: &[(String, PathBuf)], seconds: u32) -> Result<String, String> {
    if targets.is_empty() {
        return Err("No network interface to record".into());
    }
    let filter = CAPTURE_PORTS
        .iter()
        .map(|p| format!("port {p}"))
        .collect::<Vec<_>>()
        .join(" or ");
    let mut commands = Vec::new();
    let mut paths = Vec::new();
    for (interface, file) in targets {
        if interface.is_empty()
            || !interface
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '-')
        {
            return Err(format!("Unexpected network interface name: {interface}"));
        }
        let path = file
            .to_str()
            .ok_or("The temporary folder path isn't valid text")?;
        if !path
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "/._-".contains(c))
        {
            return Err("The temporary folder path has unusual characters; refusing to run a privileged command with it".into());
        }
        // -G/-W 1 makes tcpdump stop by itself after `seconds`; no `timeout` binary on macOS.
        commands.push(format!(
            "/usr/sbin/tcpdump -i {interface} -n -s {snap} -G {seconds} -W 1 -w '{path}' '{filter}' >/dev/null 2>&1 &",
            snap = super::SNAP_LEN
        ));
        paths.push(format!("'{path}'"));
    }
    let shell = format!(
        "{} wait; /bin/chmod 644 {}",
        commands.join(" "),
        paths.join(" ")
    );
    let (vms, verb) = if targets.len() > 1 {
        (" and your virtual machines", "reveal")
    } else {
        ("", "reveals")
    };
    Ok(format!(
        "with timeout of {limit} seconds\n\
         do shell script \"{shell}\" with prompt \"EncShield wants to record which servers and domain names your connection{vms} {verb} for {seconds} seconds. Nothing is kept except a summary.\" with administrator privileges\n\
         end timeout",
        limit = seconds + 240,
    ))
}

/// Reads the interface of the default route from `route -n get default`.
pub fn parse_default_interface(route_output: &str) -> Option<String> {
    route_output
        .lines()
        .find_map(|line| line.trim().strip_prefix("interface:"))
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

pub(crate) fn default_interface() -> Option<String> {
    let out = Command::new("/sbin/route")
        .args(["-n", "get", "default"])
        .output()
        .ok()?;
    parse_default_interface(&String::from_utf8_lossy(&out.stdout))
}
