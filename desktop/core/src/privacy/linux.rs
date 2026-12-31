//! Linux capture: `tcpdump` run through `pkexec`, the desktop's standard
//! polkit "authentication required" prompt.
//!
//! `pkexec` executes the program directly (no shell), so arguments can't be
//! reinterpreted; they're still validated because they run as root.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use super::CAPTURE_PORTS;

const TCPDUMP_CANDIDATES: [&str; 3] = ["/usr/sbin/tcpdump", "/usr/bin/tcpdump", "/sbin/tcpdump"];
const TIMEOUT_CANDIDATES: [&str; 2] = ["/usr/bin/timeout", "/bin/timeout"];
const PKEXEC_CANDIDATES: [&str; 2] = ["/usr/bin/pkexec", "/bin/pkexec"];

/// `timeout` exits with this when it had to stop tcpdump, which is the normal end of a capture.
const TIMED_OUT: i32 = 124;

pub fn capture(dir: &Path, seconds: u32) -> Result<(PathBuf, Option<String>), String> {
    let pkexec = first_existing(&PKEXEC_CANDIDATES)
        .ok_or("pkexec (polkit) isn't installed, so the app can't ask for administrator rights.")?;
    let tcpdump = first_existing(&TCPDUMP_CANDIDATES)
        .ok_or("tcpdump isn't installed. Install it with your package manager (for example `sudo apt install tcpdump`) and try again.")?;
    let timeout = first_existing(&TIMEOUT_CANDIDATES)
        .ok_or("The `timeout` command (coreutils) wasn't found.")?;

    let interface = std::fs::read_to_string("/proc/net/route")
        .ok()
        .and_then(|t| parse_default_interface(&t));
    let file = dir.join("capture.pcap");
    let args = build_args(timeout, tcpdump, interface.as_deref(), &file, seconds)?;

    let mut child = Command::new(pkexec)
        .args(&args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("Couldn't start pkexec: {e}"))?;

    // The authentication dialog can sit open; give the person time to answer, but not forever.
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
    let code = status.code().unwrap_or(-1);
    if code != 0 && code != TIMED_OUT {
        let mut stderr = String::new();
        if let Some(mut pipe) = child.stderr.take() {
            use std::io::Read;
            let _ = pipe.read_to_string(&mut stderr);
        }
        return Err(explain_failure(code, &stderr));
    }
    if !file.exists() {
        return Err(
            "tcpdump produced no capture file. Check that the network interface is up.".into(),
        );
    }
    Ok((file, interface))
}

fn first_existing(candidates: &[&'static str]) -> Option<&'static str> {
    candidates.iter().copied().find(|p| Path::new(p).exists())
}

pub fn explain_failure(code: i32, stderr: &str) -> String {
    match code {
        // pkexec: 126 = dialog dismissed, 127 = not authorized / authentication failed.
        126 | 127 => "Permission was declined, so nothing was captured.".into(),
        _ if stderr.trim().is_empty() => format!("Capture failed (exit code {code})."),
        _ => format!("Capture failed: {}", stderr.trim()),
    }
}

/// Arguments for `pkexec`: `timeout -s INT <n> tcpdump …`. SIGINT makes
/// tcpdump flush and close the file cleanly. `-Z root` stops distributions'
/// tcpdump from dropping to an unprivileged user that couldn't write into the
/// app's private (0700) folder.
pub fn build_args(
    timeout: &str,
    tcpdump: &str,
    interface: Option<&str>,
    file: &Path,
    seconds: u32,
) -> Result<Vec<String>, String> {
    let interface = interface.unwrap_or("any");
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
    if !path.starts_with('/')
        || !path
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "/._-".contains(c))
    {
        return Err("The temporary folder path has unusual characters; refusing to run a privileged command with it".into());
    }
    let filter = CAPTURE_PORTS
        .iter()
        .map(|p| format!("port {p}"))
        .collect::<Vec<_>>()
        .join(" or ");
    Ok(vec![
        timeout.into(),
        "-s".into(),
        "INT".into(),
        seconds.to_string(),
        tcpdump.into(),
        "-i".into(),
        interface.into(),
        "-n".into(),
        "-Z".into(),
        "root".into(),
        "-s".into(),
        super::SNAP_LEN.to_string(),
        "-w".into(),
        path.into(),
        filter,
    ])
}

/// Reads the interface of the default IPv4 route from `/proc/net/route`
/// (the row whose destination and mask are both zero). The lowest metric wins.
pub fn parse_default_interface(route_table: &str) -> Option<String> {
    route_table
        .lines()
        .skip(1)
        .filter_map(|line| {
            let cols: Vec<&str> = line.split_whitespace().collect();
            // Iface Destination Gateway Flags RefCnt Use Metric Mask ...
            if cols.len() < 8 || cols[1] != "00000000" || cols[7] != "00000000" {
                return None;
            }
            let metric: u32 = cols[6].parse().unwrap_or(u32::MAX);
            Some((metric, cols[0].to_string()))
        })
        .min_by_key(|(metric, _)| *metric)
        .map(|(_, name)| name)
}
