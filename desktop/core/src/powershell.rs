//! Runs short PowerShell scripts and returns their stdout. Windows-only at
//! runtime; on other hosts `run_script` returns an error so callers degrade
//! gracefully instead of failing to compile.
//!
//! Scripts are passed via `-EncodedCommand` (base64 of UTF-16LE) rather than
//! as a quoted `-Command` string, so no quoting/escaping of the script body is
//! ever needed. Untrusted values must never be interpolated into a script —
//! pass them through `env` and read them as `$env:NAME` inside the script.

use std::time::Duration;

/// Upper bound for any single script. Defender/CIM queries are occasionally
/// slow on a cold machine, but a hung PowerShell must not hang the app.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(45);

/// Forces UTF-8 output so non-ASCII names (AV products, startup entries)
/// survive the trip through the console code page.
const PRELUDE: &str = "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8\n\
$ErrorActionPreference = 'SilentlyContinue'\n\
$ProgressPreference = 'SilentlyContinue'\n";

pub(crate) fn probe_argument(script: &str) -> String {
    encode_command(&format!("{PRELUDE}{script}"))
}

pub fn run_script(script: &str, env: &[(&str, &str)], timeout: Duration) -> Result<String, String> {
    if std::env::consts::OS != "windows" {
        return Err("PowerShell probes are only available on Windows".into());
    }
    let encoded = probe_argument(script);
    run_hidden(
        "powershell.exe",
        &[
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-EncodedCommand",
            &encoded,
        ],
        env,
        timeout,
    )
}

/// Runs a console program without showing a window and returns its stdout,
/// killing it if it exceeds `timeout`. Windows only at runtime.
pub fn run_hidden(
    program: &str,
    args: &[&str],
    env: &[(&str, &str)],
    timeout: Duration,
) -> Result<String, String> {
    match run_hidden_with_code(program, args, env, timeout)? {
        (0, output) => Ok(output),
        (code, _) => Err(format!("{program} exited with code {code}")),
    }
}

/// Like `run_hidden`, but returns the exit code instead of treating non-zero
/// as an error (some tools, like Defender's MpCmdRun, report results that way).
pub fn run_hidden_with_code(
    program: &str,
    args: &[&str],
    env: &[(&str, &str)],
    timeout: Duration,
) -> Result<(i32, String), String> {
    if std::env::consts::OS != "windows" {
        return Err(format!("{program} is only available on Windows"));
    }
    run_hidden_windows(program, args, env, timeout)
}

#[cfg(windows)]
fn run_hidden_windows(
    program: &str,
    args: &[&str],
    env: &[(&str, &str)],
    timeout: Duration,
) -> Result<(i32, String), String> {
    use std::io::Read;
    use std::os::windows::process::CommandExt;
    use std::process::{Command, Stdio};
    use std::time::Instant;

    // Don't flash a console window for every probe when running as a GUI app.
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    let mut command = Command::new(program);
    command
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW);
    for (key, value) in env {
        command.env(key, value);
    }

    let mut child = command
        .spawn()
        .map_err(|e| format!("Failed to start {program}: {e}"))?;

    // Drain stdout on a separate thread so a chatty script can't deadlock on
    // a full pipe while we're polling for exit.
    let mut stdout = child.stdout.take().ok_or("probe stdout unavailable")?;
    let reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = stdout.read_to_end(&mut buf);
        buf
    });

    let started = Instant::now();
    let status = loop {
        match child.try_wait().map_err(|e| e.to_string())? {
            Some(status) => break status,
            None if started.elapsed() > timeout => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("{program} timed out after {}s", timeout.as_secs()));
            }
            None => std::thread::sleep(Duration::from_millis(50)),
        }
    };

    let output = reader.join().unwrap_or_default();
    let text = String::from_utf8_lossy(&output)
        .trim_start_matches('\u{feff}')
        .trim()
        .to_string();
    Ok((status.code().unwrap_or(-1), text))
}

#[cfg(not(windows))]
fn run_hidden_windows(
    _program: &str,
    _args: &[&str],
    _env: &[(&str, &str)],
    _timeout: Duration,
) -> Result<(i32, String), String> {
    unreachable!("guarded by the runtime OS check in run_hidden")
}

/// Encodes a script the way `powershell.exe -EncodedCommand` expects:
/// base64 of the UTF-16LE bytes.
pub fn encode_command(script: &str) -> String {
    let bytes: Vec<u8> = script
        .encode_utf16()
        .flat_map(|unit| unit.to_le_bytes())
        .collect();
    base64_encode(&bytes)
}

fn base64_encode(input: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        out.push(ALPHABET[(n >> 18) as usize & 63] as char);
        out.push(ALPHABET[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 {
            ALPHABET[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            ALPHABET[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_matches_known_vectors() {
        assert_eq!(base64_encode(b""), "");
        assert_eq!(base64_encode(b"f"), "Zg==");
        assert_eq!(base64_encode(b"fo"), "Zm8=");
        assert_eq!(base64_encode(b"foo"), "Zm9v");
        assert_eq!(base64_encode(b"foobar"), "Zm9vYmFy");
    }

    #[test]
    fn encodes_script_as_utf16le_base64() {
        // `[Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes('dir'))`
        assert_eq!(encode_command("dir"), "ZABpAHIA");
    }
}
