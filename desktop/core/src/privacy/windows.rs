//! Windows capture: Packet Monitor (`pktmon`, built into Windows 10 2004+),
//! run in an elevated PowerShell started through the normal UAC prompt.
//!
//! The elevated script is passed as an encoded command, never written to disk,
//! so there is no script file a non-elevated process could swap before it runs.

use std::path::{Path, PathBuf};
use std::time::Duration;

use super::CAPTURE_PORTS;
use crate::powershell::{encode_command, run_script};

pub fn capture(dir: &Path, seconds: u32) -> Result<(PathBuf, Option<String>), String> {
    let inner = build_capture_script(dir, seconds)?;
    let outer = "$p = Start-Process -FilePath powershell.exe -Verb RunAs -Wait -PassThru -WindowStyle Hidden \
        -ArgumentList @('-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-EncodedCommand',$env:DA_CAPTURE_SCRIPT)\n\
        if ($p) { 'DONE' } else { 'DECLINED' }";
    let encoded = encode_command(&inner);
    let timeout = Duration::from_secs(u64::from(seconds) + 180);
    let result = run_script(outer, &[("DA_CAPTURE_SCRIPT", &encoded)], timeout)?;
    if result.trim() == "DECLINED" {
        return Err("Administrator permission was declined, so nothing was captured.".into());
    }

    let file = dir.join("capture.pcapng");
    if file.exists() {
        return Ok((file, None));
    }
    let detail = std::fs::read_to_string(dir.join("error.txt")).unwrap_or_default();
    Err(if detail.trim().is_empty() {
        "Packet Monitor produced no capture. It needs Windows 10 version 2004 or later.".into()
    } else {
        format!("Packet Monitor failed: {}", detail.trim())
    })
}

/// Quotes a value as a PowerShell single-quoted string. PowerShell treats the
/// typographic quotes as quote characters too, so each is doubled.
pub fn ps_quote(value: &str) -> String {
    let mut out = String::from("'");
    for c in value.chars() {
        out.push(c);
        if matches!(c, '\'' | '\u{2018}' | '\u{2019}' | '\u{201A}' | '\u{201B}') {
            out.push(c);
        }
    }
    out.push('\'');
    out
}

pub fn build_capture_script(dir: &Path, seconds: u32) -> Result<String, String> {
    let dir = dir
        .to_str()
        .ok_or("The temporary folder path isn't valid text")?;
    if dir.chars().any(|c| c.is_control()) {
        return Err("The temporary folder path has control characters".into());
    }
    let filters: String = CAPTURE_PORTS
        .iter()
        .map(|p| format!("pktmon filter add -p {p} | Out-Null\n"))
        .collect();
    Ok(format!(
        "$ErrorActionPreference = 'Stop'\n\
         $dir = {dir}\n\
         $etl = Join-Path $dir 'capture.etl'\n\
         $pcap = Join-Path $dir 'capture.pcapng'\n\
         try {{\n\
         pktmon stop | Out-Null\n\
         pktmon filter remove | Out-Null\n\
         {filters}\
         pktmon start --capture --comp nics --pkt-size {snap} --file-name $etl | Out-Null\n\
         Start-Sleep -Seconds {seconds}\n\
         pktmon stop | Out-Null\n\
         pktmon filter remove | Out-Null\n\
         pktmon etl2pcap $etl --out $pcap | Out-Null\n\
         }} catch {{\n\
         $_ | Out-String | Set-Content -Path (Join-Path $dir 'error.txt')\n\
         try {{ pktmon stop | Out-Null }} catch {{}}\n\
         }}\n",
        dir = ps_quote(dir),
        snap = super::SNAP_LEN,
    ))
}
