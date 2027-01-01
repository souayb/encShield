//! Sockets and owning processes on macOS from `nettop`, which (unlike
//! `lsof`) sees every process without administrator rights and (unlike
//! `netstat -v`) prints full IPv6 addresses.
//!
//! `nettop -L 1 -n -x -J state` prints one CSV sample: a line per process
//! (`Google Chrome He.8425,,`) followed by a line per socket
//! (`tcp4 192.168.1.2:59678<->17.57.146.54:5223,Established,`). IPv4
//! endpoints use `ip:port`, IPv6 `ip.port`, and `*` for "any".

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use super::{code_signature, run};
use crate::network::{SignatureInfo, Socket};

const NETTOP_TIMEOUT: Duration = Duration::from_secs(10);

pub fn read_sockets() -> Result<Vec<Socket>, String> {
    let out = run(
        "/usr/bin/nettop",
        &["-L", "1", "-n", "-x", "-J", "state"],
        NETTOP_TIMEOUT,
    )?;
    if out.code != 0 {
        return Err(format!("nettop failed: {}", out.stderr.trim()));
    }
    Ok(parse_nettop(&out.stdout))
}

pub fn parse_nettop(text: &str) -> Vec<Socket> {
    let mut sockets = Vec::new();
    let mut pid: Option<u32> = None;
    for line in text.lines() {
        let line = line.trim_end().trim_end_matches(',');
        let Some((head, rest)) = line.split_once(' ') else {
            pid = process_pid(line);
            continue;
        };
        let (version, protocol) = match head {
            "tcp4" => (4, "TCP"),
            "tcp6" => (6, "TCP"),
            "udp4" => (4, "UDP"),
            "udp6" => (6, "UDP"),
            _ => {
                pid = process_pid(line);
                continue;
            }
        };
        let Some(owner) = pid else { continue };
        let (endpoints, state) = rest.rsplit_once(',').unwrap_or((rest, ""));
        let Some((local, remote)) = endpoints.split_once("<->") else {
            continue;
        };
        let Some((local_ip, local_port)) = parse_endpoint(local, version) else {
            continue;
        };
        let remote =
            parse_endpoint(remote, version).filter(|(ip, port)| !ip.is_unspecified() && *port != 0);
        let state = match state.trim() {
            "Established" => "ESTABLISHED",
            "Listen" => "LISTENING",
            "SynSent" => "SYN_SENT",
            "TimeWait" => "TIME_WAIT",
            "CloseWait" => "CLOSE_WAIT",
            other => other,
        };
        sockets.push(Socket {
            protocol,
            local_ip,
            local_port,
            remote,
            state: state.to_string(),
            pid: owner,
        });
    }
    sockets
}

/// `Code Helper.63413` → 63413. Process names can contain dots and spaces;
/// the PID is always after the last dot.
fn process_pid(line: &str) -> Option<u32> {
    line.rsplit_once('.')?.1.parse().ok()
}

fn parse_endpoint(text: &str, version: u8) -> Option<(IpAddr, u16)> {
    let separator = if version == 4 { ':' } else { '.' };
    let (host, port) = text.trim().rsplit_once(separator)?;
    let port: u16 = port.parse().ok()?;
    let host = host.split('%').next()?; // drop the IPv6 scope (`fe80::1%en0`)
    let ip = if host == "*" {
        if version == 4 {
            IpAddr::V4(Ipv4Addr::UNSPECIFIED)
        } else {
            IpAddr::V6(Ipv6Addr::UNSPECIFIED)
        }
    } else {
        host.parse().ok()?
    };
    Some((ip, port))
}

/// Checks code signatures in parallel; `codesign --verify` takes ~0.2 s each.
pub fn check_signatures(paths: &[String]) -> Vec<(String, SignatureInfo)> {
    std::thread::scope(|scope| {
        let handles: Vec<_> = paths
            .iter()
            .map(|p| scope.spawn(move || (p.clone(), code_signature(p))))
            .collect();
        handles.into_iter().filter_map(|h| h.join().ok()).collect()
    })
}
