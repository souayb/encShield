//! Virtual machines on this Mac's shared and bridged networks (UTM, Parallels, VMware, Docker
//! and anything else built on Apple's vmnet), without administrator rights.
//!
//! A VM on a vmnet network has no socket on the Mac: its frames enter a `bridge1xx` switch through
//! its own `vmenetN` interface and the kernel NATs them out, so per-app tools (`nettop`) never see
//! that traffic. What the Mac does expose:
//! - `ifconfig bridge100 addr`: each VM's MAC address and its `vmenetN` interface;
//! - `netstat -ibn`: byte counters per interface, so per VM (on `vmenetN`, output = to the VM);
//! - `/var/db/dhcpd_leases`: the IP address and host name vmnet's DHCP server gave each MAC;
//! - UTM's VM configurations: the VM's name for its MAC address.

use std::collections::HashMap;
use std::path::Path;
use std::time::Duration;

use serde::Serialize;

use super::run;

const TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Serialize, Clone, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct VirtualMachine {
    /// The VM's name in UTM, else its host name, else its MAC address.
    pub name: String,
    /// Host name the VM gave when it asked for an address.
    pub hostname: Option<String>,
    pub ip: Option<String>,
    pub mac: String,
    /// `vmenet0`: the VM's own interface on the Mac.
    pub interface: String,
    /// `bridge100`: the virtual switch it is on.
    pub bridge: String,
    /// `UTM` when the MAC matches a UTM VM.
    pub app: Option<String>,
    /// Bytes delivered to the VM (its downloads) since the interface came up.
    pub rx_bytes: u64,
    /// Bytes sent by the VM (its uploads).
    pub tx_bytes: u64,
}

/// `be:f4:48:1d:75:81` from `be:f4:48:1d:75:81`, `1,be:f4:...` or `3a:e8:5c:54:f9:b3`, with each
/// octet two digits (macOS drops leading zeros: `0:2`).
pub fn normalize_mac(raw: &str) -> Option<String> {
    let raw = raw.trim();
    let raw = raw.strip_prefix("1,").unwrap_or(raw);
    let octets: Vec<&str> = raw.split(':').collect();
    if octets.len() != 6
        || !octets
            .iter()
            .all(|o| (1..=2).contains(&o.len()) && o.chars().all(|c| c.is_ascii_hexdigit()))
    {
        return None;
    }
    Some(
        octets
            .iter()
            .map(|o| format!("{:0>2}", o.to_ascii_lowercase()))
            .collect::<Vec<_>>()
            .join(":"),
    )
}

/// `ifconfig bridge100 addr`: `3a:e8:5c:54:f9:b3 Vlan1 vmenet0 1199 flags=0<>` → (MAC, member).
pub fn parse_bridge_addresses(text: &str) -> Vec<(String, String)> {
    text.lines()
        .filter_map(|line| {
            let mut parts = line.split_whitespace();
            let mac = normalize_mac(parts.next()?)?;
            let member = parts.nth(1)?.to_string();
            Some((mac, member))
        })
        .collect()
}

/// `netstat -ibn`: interface → (received, sent) bytes, from the `<Link#N>` rows (64-bit counters).
pub fn parse_netstat_bytes(text: &str) -> HashMap<String, (u64, u64)> {
    let mut lines = text.lines();
    let Some(header) = lines.next() else {
        return HashMap::new();
    };
    let columns: Vec<&str> = header.split_whitespace().collect();
    let (Some(ibytes), Some(obytes)) = (
        columns.iter().position(|c| *c == "Ibytes"),
        columns.iter().position(|c| *c == "Obytes"),
    ) else {
        return HashMap::new();
    };
    let mut out = HashMap::new();
    for line in lines {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields
            .get(2)
            .is_none_or(|network| !network.starts_with("<Link#"))
        {
            continue;
        }
        // Link rows without a MAC address have one column fewer before the counters.
        let shift = columns.len().saturating_sub(fields.len());
        let get = |i: usize| {
            fields
                .get(i.saturating_sub(shift))
                .and_then(|v| v.parse::<u64>().ok())
        };
        if let (Some(name), Some(rx), Some(tx)) = (fields.first(), get(ibytes), get(obytes)) {
            out.entry(name.to_string()).or_insert((rx, tx));
        }
    }
    out
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lease {
    pub ip: String,
    pub hostname: Option<String>,
    /// Expiry (seconds since 1970); the newest lease for a MAC wins.
    pub expires: u64,
}

/// `/var/db/dhcpd_leases`: `{ name=… ip_address=… hw_address=1,be:f4:… lease=0x6b071283 }` per lease.
pub fn parse_leases(text: &str) -> HashMap<String, Lease> {
    let mut out: HashMap<String, Lease> = HashMap::new();
    for block in text.split('{').skip(1) {
        let block = block.split('}').next().unwrap_or_default();
        let field = |key: &str| {
            block
                .lines()
                .find_map(|l| l.trim().strip_prefix(key).and_then(|v| v.strip_prefix('=')))
                .map(str::trim)
        };
        let (Some(mac), Some(ip)) = (
            field("hw_address").and_then(normalize_mac),
            field("ip_address"),
        ) else {
            continue;
        };
        let expires = field("lease")
            .and_then(|v| u64::from_str_radix(v.trim_start_matches("0x"), 16).ok())
            .unwrap_or(0);
        let lease = Lease {
            ip: ip.to_string(),
            hostname: field("name").filter(|n| !n.is_empty()).map(String::from),
            expires,
        };
        match out.get(&mac) {
            Some(existing) if existing.expires >= lease.expires => {}
            _ => {
                out.insert(mac, lease);
            }
        }
    }
    out
}

/// UTM VM names by MAC, from each `*.utm/config.plist` (`Network[].MacAddress`) under `documents`.
pub fn utm_names(documents: &Path) -> HashMap<String, String> {
    let mut out = HashMap::new();
    let Ok(entries) = std::fs::read_dir(documents) else {
        return out;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("utm") {
            continue;
        }
        let Some(name) = path.file_stem().and_then(|s| s.to_str()).map(String::from) else {
            continue;
        };
        let Ok(config) = plist::Value::from_file(path.join("config.plist")) else {
            continue;
        };
        let networks = config
            .as_dictionary()
            .and_then(|d| d.get("Network"))
            .and_then(|n| n.as_array())
            .cloned()
            .unwrap_or_default();
        for network in networks {
            if let Some(mac) = network
                .as_dictionary()
                .and_then(|d| d.get("MacAddress"))
                .and_then(|m| m.as_string())
                .and_then(normalize_mac)
            {
                out.insert(mac, name.clone());
            }
        }
    }
    out
}

/// Joins the pieces into one entry per VM interface (pure, for tests).
pub fn assemble(
    bridges: &[(String, Vec<(String, String)>)],
    counters: &HashMap<String, (u64, u64)>,
    leases: &HashMap<String, Lease>,
    utm: &HashMap<String, String>,
) -> Vec<VirtualMachine> {
    let mut out = Vec::new();
    for (bridge, members) in bridges {
        for (mac, interface) in members {
            // Only VM interfaces: a bridged physical port (en0) carries the Mac's own traffic.
            if !interface.starts_with("vmenet") {
                continue;
            }
            let lease = leases.get(mac);
            let app = utm.get(mac).map(|_| "UTM".to_string());
            let hostname = lease.and_then(|l| l.hostname.clone());
            // On a vmenet interface, output is what the Mac delivers to the VM.
            let (to_mac, to_vm) = counters.get(interface).copied().unwrap_or((0, 0));
            out.push(VirtualMachine {
                name: utm
                    .get(mac)
                    .cloned()
                    .or_else(|| hostname.clone())
                    .unwrap_or_else(|| format!("Virtual machine {mac}")),
                hostname,
                ip: lease.map(|l| l.ip.clone()),
                mac: mac.clone(),
                interface: interface.clone(),
                bridge: bridge.clone(),
                app,
                rx_bytes: to_vm,
                tx_bytes: to_mac,
            });
        }
    }
    out.sort_by(|a, b| a.name.cmp(&b.name).then(a.interface.cmp(&b.interface)));
    out
}

/// vmnet bridges (`bridge100` and up) and their members.
fn bridges() -> Vec<(String, Vec<(String, String)>)> {
    let list = run("/sbin/ifconfig", &["-l"], TIMEOUT)
        .map(|o| o.stdout)
        .unwrap_or_default();
    list.split_whitespace()
        .filter(|n| {
            n.strip_prefix("bridge")
                .and_then(|d| d.parse::<u32>().ok())
                .is_some_and(|n| n >= 100)
        })
        .map(|bridge| {
            let addresses = run("/sbin/ifconfig", &[bridge, "addr"], TIMEOUT)
                .map(|o| o.stdout)
                .unwrap_or_default();
            (bridge.to_string(), parse_bridge_addresses(&addresses))
        })
        .collect()
}

/// The vmnet bridge names (the Privacy capture records them alongside the default interface).
pub fn bridge_names() -> Vec<String> {
    bridges()
        .into_iter()
        .filter(|(_, members)| members.iter().any(|(_, m)| m.starts_with("vmenet")))
        .map(|(b, _)| b)
        .collect()
}

/// Every VM currently on a vmnet bridge. Empty when none is running (or not on macOS).
pub fn list() -> Vec<VirtualMachine> {
    if std::env::consts::OS != "macos" {
        return Vec::new();
    }
    let bridges = bridges();
    if bridges.iter().all(|(_, members)| members.is_empty()) {
        return Vec::new();
    }
    let counters = parse_netstat_bytes(
        &run("/usr/sbin/netstat", &["-ibn"], TIMEOUT)
            .map(|o| o.stdout)
            .unwrap_or_default(),
    );
    let leases = parse_leases(&std::fs::read_to_string("/var/db/dhcpd_leases").unwrap_or_default());
    let utm = dirs::home_dir()
        .map(|h| utm_names(&h.join("Library/Containers/com.utmapp.UTM/Data/Documents")))
        .unwrap_or_default();
    assemble(&bridges, &counters, &leases, &utm)
}

#[cfg(test)]
mod tests {
    use super::*;

    const NETSTAT: &str = "Name       Mtu   Network       Address            Ipkts Ierrs     Ibytes    Opkts Oerrs     Obytes  Coll
vmenet0    1500  <Link#24>   ce:89:56:6a:53:05   281792     0   49175957  1459506     0 1999100280     0
bridge100  1500  <Link#25>   6e:7e:67:7b:4a:64   281537     0   49133914  2919016     0 3998204328     0
bridge100  1500  192.168.64    192.168.64.1      281537     -   49133914  2919016     - 3998204328     -
utun0      1380  <Link#18>                         1000     0     123456      900     0     654321     0
";

    const LEASES: &str = "{
\tname=WIN-14CRHVVFN4F
\tip_address=192.168.64.3
\thw_address=1,3a:e8:5c:54:f9:b3
\tidentifier=1,3a:e8:5c:54:f9:b3
\tlease=0x6b071283
}
{
\tname=old
\tip_address=192.168.64.2
\thw_address=1,3a:e8:5c:54:f9:b3
\tlease=0x6a000000
}
{
\tname=iakeneya
\tip_address=192.168.64.10
\thw_address=ff,f1:f5:dd:7f:0:2:0:0:ab:11:e5:bc:4f:5f:5:ac:51:a9
\tlease=0x6b023a9b
}
";

    #[test]
    fn macs_are_normalized() {
        assert_eq!(
            normalize_mac("1,be:f4:48:1d:75:81").as_deref(),
            Some("be:f4:48:1d:75:81")
        );
        assert_eq!(
            normalize_mac("3A:E8:5C:54:F9:B3").as_deref(),
            Some("3a:e8:5c:54:f9:b3")
        );
        assert_eq!(
            normalize_mac("2:0:5e:0:0:fb").as_deref(),
            Some("02:00:5e:00:00:fb")
        );
        assert_eq!(normalize_mac("ff,f1:f5:dd:7f:0:2:0:0:ab:11"), None);
    }

    #[test]
    fn parses_bridge_counters_and_leases() {
        assert_eq!(
            parse_bridge_addresses("3a:e8:5c:54:f9:b3 Vlan1 vmenet0 1199 flags=0<>\n"),
            vec![("3a:e8:5c:54:f9:b3".into(), "vmenet0".into())]
        );
        let counters = parse_netstat_bytes(NETSTAT);
        assert_eq!(counters["vmenet0"], (49_175_957, 1_999_100_280));
        assert_eq!(counters["bridge100"], (49_133_914, 3_998_204_328));
        assert_eq!(counters["utun0"], (123_456, 654_321));
        let leases = parse_leases(LEASES);
        assert_eq!(
            leases.len(),
            1,
            "client-id leases without a MAC are skipped"
        );
        assert_eq!(
            leases["3a:e8:5c:54:f9:b3"],
            Lease {
                ip: "192.168.64.3".into(),
                hostname: Some("WIN-14CRHVVFN4F".into()),
                expires: 0x6b071283
            }
        );
    }

    #[test]
    fn assembles_named_vms() {
        let bridges = vec![(
            "bridge100".to_string(),
            vec![
                ("3a:e8:5c:54:f9:b3".to_string(), "vmenet0".to_string()),
                ("aa:bb:cc:dd:ee:ff".to_string(), "en0".to_string()),
            ],
        )];
        let utm = HashMap::from([("3a:e8:5c:54:f9:b3".to_string(), "Windows".to_string())]);
        let vms = assemble(
            &bridges,
            &parse_netstat_bytes(NETSTAT),
            &parse_leases(LEASES),
            &utm,
        );
        assert_eq!(
            vms,
            vec![VirtualMachine {
                name: "Windows".into(),
                hostname: Some("WIN-14CRHVVFN4F".into()),
                ip: Some("192.168.64.3".into()),
                mac: "3a:e8:5c:54:f9:b3".into(),
                interface: "vmenet0".into(),
                bridge: "bridge100".into(),
                app: Some("UTM".into()),
                rx_bytes: 1_999_100_280,
                tx_bytes: 49_175_957,
            }]
        );
        // Without UTM: the host name, then the MAC.
        let vms = assemble(
            &bridges,
            &HashMap::new(),
            &parse_leases(LEASES),
            &HashMap::new(),
        );
        assert_eq!(vms[0].name, "WIN-14CRHVVFN4F");
        let vms = assemble(&bridges, &HashMap::new(), &HashMap::new(), &HashMap::new());
        assert_eq!(vms[0].name, "Virtual machine 3a:e8:5c:54:f9:b3");
    }

    /// Lists the VMs running on this Mac (prints them).
    #[cfg(target_os = "macos")]
    #[test]
    fn live_list() {
        eprintln!("{:#?}", list());
    }
}
