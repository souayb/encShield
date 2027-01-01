//! macOS backends for the features that are built on PowerShell on Windows:
//! security posture (`security`), startup items (`startup`, launchd),
//! connections (`network`, `nettop`) and file provenance (`provenance`,
//! quarantine and "where from" extended attributes).
//!
//! Like the rest of the core, this compiles on every platform and is chosen
//! at runtime, so the parsers and grading are unit-tested on any host. Every
//! probe uses tools that ship with macOS and works without administrator
//! rights; anything that can't be read is reported as unknown, not guessed.

pub mod admin_access;
pub mod advanced;
pub mod hw_sensors;
pub mod network;
pub mod provenance;
pub mod security;
pub mod sensors;
pub mod site_watch;
pub mod startup;
pub mod vms;

use std::io::Read;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::network::SignatureInfo;

pub const PROBE_TIMEOUT: Duration = Duration::from_secs(20);

pub struct Output {
    pub code: i32,
    pub stdout: String,
    pub stderr: String,
}

/// Runs a program (never a shell) with a time limit. Output is drained on
/// separate threads so a chatty tool can't block on a full pipe.
pub fn run(program: &str, args: &[&str], timeout: Duration) -> Result<Output, String> {
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("Couldn't run {program}: {e}"))?;
    let drain = |pipe: Option<Box<dyn Read + Send>>| {
        std::thread::spawn(move || {
            let mut bytes = Vec::new();
            if let Some(mut pipe) = pipe {
                let _ = pipe.read_to_end(&mut bytes);
            }
            String::from_utf8_lossy(&bytes).into_owned()
        })
    };
    let stdout = drain(
        child
            .stdout
            .take()
            .map(|p| Box::new(p) as Box<dyn Read + Send>),
    );
    let stderr = drain(
        child
            .stderr
            .take()
            .map(|p| Box::new(p) as Box<dyn Read + Send>),
    );

    let started = Instant::now();
    let status = loop {
        match child.try_wait().map_err(|e| e.to_string())? {
            Some(status) => break status,
            None if started.elapsed() > timeout => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("{program} took too long and was stopped"));
            }
            None => std::thread::sleep(Duration::from_millis(20)),
        }
    };
    Ok(Output {
        code: status.code().unwrap_or(-1),
        stdout: stdout.join().unwrap_or_default(),
        stderr: stderr.join().unwrap_or_default(),
    })
}

/// Whether the signed-in user is in the `admin` group (can approve password prompts).
pub fn is_admin_user() -> bool {
    run("/usr/bin/id", &["-Gn"], PROBE_TIMEOUT)
        .map(|o| o.stdout.split_whitespace().any(|g| g == "admin"))
        .unwrap_or(false)
}

pub fn current_uid() -> Option<u32> {
    run("/usr/bin/id", &["-u"], PROBE_TIMEOUT)
        .ok()?
        .stdout
        .trim()
        .parse()
        .ok()
}

/// Code signature of an executable, in the same vocabulary the Windows
/// Authenticode check uses: `Valid`, `NotSigned`, `AdHoc` (signed without a
/// publisher identity, as local builds and many Homebrew tools are) or
/// `Invalid` (modified after signing).
pub fn code_signature(path: &str) -> SignatureInfo {
    let details = run(
        "/usr/bin/codesign",
        &["-dv", "--verbose=2", path],
        PROBE_TIMEOUT,
    );
    let Ok(details) = details else {
        return SignatureInfo {
            status: "Unknown".into(),
            signer: None,
        };
    };
    // codesign prints its details on stderr.
    let (status, signer) = parse_codesign_details(&details.stderr);
    // Apple's own binaries live on the sealed, SIP-protected system volume;
    // verifying them again is slow and some legitimately use legacy formats.
    if status != "Valid" || details.stderr.contains("Platform identifier=") {
        return SignatureInfo {
            status: status.into(),
            signer,
        };
    }
    match run("/usr/bin/codesign", &["--verify", path], PROBE_TIMEOUT) {
        Ok(v) if v.code == 0 || !indicates_tampering(&v.stderr) => SignatureInfo {
            status: "Valid".into(),
            signer,
        },
        Ok(_) => SignatureInfo {
            status: "Invalid".into(),
            signer,
        },
        Err(_) => SignatureInfo {
            status: "Unknown".into(),
            signer,
        },
    }
}

/// Signer name and whether the code is part of macOS itself (a platform binary), without
/// verifying the whole bundle. Fast enough to run for every installed app.
pub fn code_signature_details(path: &str) -> (String, bool) {
    match run(
        "/usr/bin/codesign",
        &["-dv", "--verbose=2", path],
        PROBE_TIMEOUT,
    ) {
        Ok(out) => (
            parse_codesign_details(&out.stderr).1.unwrap_or_default(),
            out.stderr.contains("Platform identifier="),
        ),
        Err(_) => (String::new(), false),
    }
}

/// `codesign --verify` also fails for harmless reasons (Finder metadata,
/// obsolete resource envelopes). Only these mean the code changed after signing.
pub fn indicates_tampering(stderr: &str) -> bool {
    let t = stderr.to_lowercase();
    [
        "modified",
        "sealed resource is missing or invalid",
        "invalid signature",
        "invalid info.plist",
        "file added",
        "file missing",
    ]
    .iter()
    .any(|m| t.contains(m))
}

/// Reads `codesign -dv --verbose=2` output (stderr). Returns the status before
/// verification (`Valid` meaning "has an identity") and the signer.
pub fn parse_codesign_details(text: &str) -> (&'static str, Option<String>) {
    if text.contains("not signed at all") {
        return ("NotSigned", None);
    }
    if text.lines().any(|l| l.trim() == "Signature=adhoc") {
        return ("AdHoc", None);
    }
    let authority = text
        .lines()
        .find_map(|l| l.trim().strip_prefix("Authority="))
        .map(|a| {
            let a = [
                "Developer ID Application: ",
                "Apple Distribution: ",
                "Apple Development: ",
                "Mac Developer: ",
            ]
            .iter()
            .find_map(|prefix| a.strip_prefix(prefix))
            .unwrap_or(a);
            match a {
                "Software Signing" | "macOS Software Signing" => "Apple".to_string(),
                // Apple re-signs every Mac App Store app; the developer isn't named in the signature.
                "Apple Mac OS Application Signing" => "Mac App Store".to_string(),
                other => other.to_string(),
            }
        });
    match authority {
        Some(signer) => ("Valid", Some(signer)),
        None if text.contains("Identifier=") => ("AdHoc", None),
        None => ("Unknown", None),
    }
}

/// The installed app an executable belongs to: the outermost `.app`, so a
/// helper nested inside Chrome's framework resolves to Google Chrome itself.
pub fn enclosing_app(path: &Path) -> Option<&Path> {
    path.ancestors()
        .filter(|p| p.extension().is_some_and(|e| e.eq_ignore_ascii_case("app")))
        .last()
}

/// `2026-11-20T08:15:00Z` from a `SystemTime`.
pub fn iso_utc(time: SystemTime) -> Option<String> {
    let secs = time.duration_since(UNIX_EPOCH).ok()?.as_secs() as i64;
    let (days, rem) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
    let (y, m, d) = civil_from_days(days);
    Some(format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    ))
}

/// Days since the Unix epoch for an ISO date or date-time (only the date part is used).
pub fn days_from_iso(text: &str) -> Option<i64> {
    let date = text.get(..10)?;
    let mut parts = date.split('-');
    let y: i64 = parts.next()?.parse().ok()?;
    let m: i64 = parts.next()?.parse().ok()?;
    let d: i64 = parts.next()?.parse().ok()?;
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return None;
    }
    // Howard Hinnant's days_from_civil.
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some(era * 146_097 + doe - 719_468)
}

pub fn today_days() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64 / 86_400)
        .unwrap_or(0)
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (yoe + era * 400 + i64::from(m <= 2), m, d)
}

#[cfg(test)]
mod tests;
