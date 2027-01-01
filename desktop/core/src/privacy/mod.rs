//! "What can my ISP see?": records a short window of this PC's internet traffic
//! and reports what an observer on the wire could read even though most of it
//! is HTTPS — plaintext DNS lookups, the server names in TLS handshakes, and
//! how much data went where.
//!
//! Capturing packets needs administrator rights, so the work is split:
//! - `mac` / `linux` / `windows` run the platform's capture tool (`tcpdump`
//!   through the standard macOS admin prompt or polkit's `pkexec`, `pktmon`
//!   through UAC) and leave a capture file in a private temp folder.
//! - `capture_file` and `protocols` parse that file; `analyze` here turns it into
//!   a report. All of that is pure, so it's unit-tested with synthetic packets.
//!
//! Privacy of the recording itself: only aggregates leave this module. The raw
//! capture holds browsing history, so it's deleted as soon as it's parsed.

mod capture_file;
mod linux;
pub mod live;
pub(crate) mod mac;
mod protocols;
mod quic;
mod windows;

use serde::Serialize;
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::network::{classify_ip, IpScope};
use capture_file::{decode, for_each_frame, Transport};
use protocols::{looks_like_tls_handshake, parse_client_hello, parse_dns};

pub const MIN_SECONDS: u32 = 10;
pub const MAX_SECONDS: u32 = 60;

/// Capture filter shared by both platforms' documentation of what is recorded:
/// DNS, DNS-over-TLS and HTTPS/QUIC. Nothing else is captured.
pub const CAPTURE_PORTS: [u16; 3] = [53, 853, 443];

/// Bytes kept per packet. TLS hellos are 500–1800 bytes; this is enough for the
/// server name but not for the content of anything.
pub const SNAP_LEN: u32 = 1600;

#[derive(Debug, Serialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct PrivacyInfo {
    pub platform: &'static str,
    pub supported: bool,
    pub tool: &'static str,
    pub note: String,
}

pub fn info() -> PrivacyInfo {
    match std::env::consts::OS {
        "windows" => PrivacyInfo {
            platform: "windows",
            supported: true,
            tool: "pktmon",
            note: "Uses Windows' built-in Packet Monitor. Windows will ask for administrator permission.".into(),
        },
        "macos" => PrivacyInfo {
            platform: "macos",
            supported: true,
            tool: "tcpdump",
            note: "Uses the built-in tcpdump. macOS will ask for your password.".into(),
        },
        "linux" => PrivacyInfo {
            platform: "linux",
            supported: true,
            tool: "tcpdump",
            note: "Uses tcpdump (install it with your package manager if it's missing). Your desktop will ask for your password.".into(),
        },
        _ => PrivacyInfo {
            platform: "other",
            supported: false,
            tool: "",
            note: "Traffic capture is available on Windows, macOS and Linux.".into(),
        },
    }
}

#[derive(Debug, Serialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum Level {
    High,
    Medium,
    Info,
    Good,
}

#[derive(Debug, Serialize, Clone, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Finding {
    pub level: Level,
    pub title: String,
    pub detail: String,
    pub remediation: Option<String>,
}

#[derive(Debug, Serialize, Clone, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DnsName {
    pub name: String,
    pub count: u32,
    /// `adult` when the name is an adult site (`content_filter`).
    pub category: Option<&'static str>,
}

#[derive(Debug, Serialize, Clone, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct TlsName {
    pub name: String,
    pub count: u32,
    /// The connection used Encrypted Client Hello; `name` is only the provider's public name.
    pub ech: bool,
    pub category: Option<&'static str>,
}

#[derive(Debug, Serialize, Clone, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ResolverUse {
    pub address: String,
    pub queries: u32,
    /// `local` (router or local forwarder), `public` (a well-known resolver) or `other` (likely the ISP's).
    pub kind: &'static str,
    pub label: Option<String>,
}

#[derive(Debug, Serialize, Clone, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Destination {
    pub address: String,
    pub name: Option<String>,
    pub bytes: u64,
    pub packets: u64,
    pub quic: bool,
    pub category: Option<&'static str>,
}

/// What one virtual machine did during the capture, recorded on its bridge before the Mac's NAT
/// (macOS vmnet). The same traffic is also part of the Mac's totals, after NAT.
#[derive(Debug, Serialize, Clone, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct VmActivity {
    pub name: String,
    /// The VM's address on the virtual network.
    pub address: String,
    pub bytes: u64,
    pub packets: u64,
    /// Names it looked up (DNS) or connected to (TLS), busiest first.
    pub domains: Vec<DnsName>,
    pub destinations: Vec<Destination>,
    /// Adult sites among `domains`.
    pub adult_domains: Vec<String>,
}

#[derive(Debug, Serialize, Clone, Default)]
#[serde(rename_all = "camelCase")]
pub struct PrivacyReport {
    pub supported: bool,
    pub platform: String,
    pub tool: String,
    pub interface: Option<String>,
    pub duration_secs: u32,
    pub captured_at_ms: u64,
    pub total_packets: u64,
    pub total_bytes: u64,
    pub plaintext_dns_queries: u32,
    pub tls_handshakes: u32,
    pub quic_packets: u64,
    pub dot_packets: u64,
    /// Distinct domains an observer could learn from DNS and TLS combined.
    pub visible_domains: u32,
    pub dns_queries: Vec<DnsName>,
    pub tls_names: Vec<TlsName>,
    pub resolvers: Vec<ResolverUse>,
    pub destinations: Vec<Destination>,
    pub encrypted_dns_providers: Vec<String>,
    /// Adult sites among the names this computer looked up or connected to.
    pub adult_domains: Vec<String>,
    /// macOS: virtual machines on a shared (vmnet) network and what they did.
    pub virtual_machines: Vec<VmActivity>,
    pub findings: Vec<Finding>,
    pub error: Option<String>,
}

// ---------- Analysis ----------

#[derive(Default)]
struct HelloBuf {
    base: u32,
    data: Vec<u8>,
    done: bool,
}

#[derive(Default)]
pub struct Aggregate {
    dns: HashMap<String, u32>,
    resolvers: HashMap<IpAddr, u32>,
    tls: HashMap<String, (u32, bool)>,
    tls_without_name: u32,
    dest: HashMap<IpAddr, (u64, u64)>,
    quic: HashSet<IpAddr>,
    quic_packets: u64,
    dot_packets: u64,
    /// IP → name, learned from DNS answers and TLS names.
    names: HashMap<IpAddr, String>,
    tls_names_by_ip: HashMap<IpAddr, String>,
    total_packets: u64,
    total_bytes: u64,
    plaintext_dns: u32,
}

type FlowKey = (IpAddr, u16, IpAddr, u16);

pub fn analyze(bytes: &[u8]) -> Result<Aggregate, String> {
    Ok(analyze_grouped(bytes, |_, _| Some(()))?
        .remove(&())
        .unwrap_or_default())
}

/// Like `analyze`, with one aggregate per key; packets whose key is `None` are skipped.
/// Used to split a VM bridge capture by the VM's address.
pub fn analyze_grouped<K: std::hash::Hash + Eq>(
    bytes: &[u8],
    key: impl Fn(IpAddr, IpAddr) -> Option<K>,
) -> Result<HashMap<K, Aggregate>, String> {
    let mut groups: HashMap<K, Aggregate> = HashMap::new();
    let mut hellos: HashMap<FlowKey, HelloBuf> = HashMap::new();
    let mut quic_hellos: HashMap<FlowKey, quic::HelloAssembler> = HashMap::new();

    for_each_frame(bytes, |frame| {
        let Some(pkt) = decode(&frame) else { return };
        let Some(group) = key(pkt.src, pkt.dst) else {
            return;
        };
        let agg = groups.entry(group).or_default();
        let orig = u64::from(frame.orig_len);

        // The "remote" end is whichever side is on the public internet; LAN-only
        // frames (router chatter, mDNS) aren't something the ISP sees.
        let remote = if classify_ip(&pkt.dst) == IpScope::Public {
            Some(pkt.dst)
        } else if classify_ip(&pkt.src) == IpScope::Public {
            Some(pkt.src)
        } else {
            None
        };
        agg.total_packets += 1;
        agg.total_bytes += orig;
        if let Some(ip) = remote {
            let entry = agg.dest.entry(ip).or_default();
            entry.0 += orig;
            entry.1 += 1;
        }

        match (pkt.transport, pkt.dst_port, pkt.src_port) {
            (Transport::Udp, 53, _) => {
                if let Some(msg) = parse_dns(pkt.payload).filter(|m| !m.is_response) {
                    *agg.dns.entry(msg.name).or_default() += 1;
                    *agg.resolvers.entry(pkt.dst).or_default() += 1;
                    agg.plaintext_dns += 1;
                }
            }
            (Transport::Udp, _, 53) => {
                if let Some(msg) = parse_dns(pkt.payload).filter(|m| m.is_response) {
                    for ip in msg.addresses {
                        agg.names.entry(ip).or_insert_with(|| msg.name.clone());
                    }
                }
            }
            (Transport::Udp | Transport::Tcp, 853, _) => agg.dot_packets += 1,
            (Transport::Udp, 443, _) => {
                if let Some(ip) = remote {
                    agg.quic.insert(ip);
                }
                agg.quic_packets += 1;
                // Client Initial packets carry the ClientHello, readable by anyone on the path.
                if let Some(initial) = quic::decrypt_client_initial(pkt.payload) {
                    if quic_hellos.len() > 50_000 {
                        quic_hellos.retain(|_, a| !a.done);
                    }
                    let assembler = quic_hellos
                        .entry((pkt.src, pkt.src_port, pkt.dst, pkt.dst_port))
                        .or_default();
                    if let Some(hello) = assembler.add(initial.crypto) {
                        match hello.sni {
                            Some(name) => {
                                let entry = agg.tls.entry(name.clone()).or_insert((0, false));
                                entry.0 += 1;
                                entry.1 |= hello.ech;
                                agg.tls_names_by_ip.entry(pkt.dst).or_insert(name);
                            }
                            None => agg.tls_without_name += 1,
                        }
                    }
                }
            }
            (Transport::Tcp, 443, _) if !pkt.payload.is_empty() => {
                let key = (pkt.src, pkt.src_port, pkt.dst, pkt.dst_port);
                if hellos.len() > 50_000 {
                    hellos.retain(|_, b| !b.done);
                }
                let buf = match hellos.get_mut(&key) {
                    Some(buf) => buf,
                    None if looks_like_tls_handshake(pkt.payload) => {
                        hellos.entry(key).or_insert(HelloBuf {
                            base: pkt.tcp_seq,
                            data: Vec::new(),
                            done: false,
                        })
                    }
                    None => return,
                };
                if buf.done {
                    return;
                }
                // A ClientHello with post-quantum key shares exceeds one segment, so
                // stitch the first few segments together in order.
                if pkt.tcp_seq.wrapping_sub(buf.base) as usize == buf.data.len() {
                    buf.data.extend_from_slice(pkt.payload);
                }
                if let Some(hello) = parse_client_hello(&buf.data) {
                    if hello.sni.is_some() || hello.complete {
                        buf.done = true;
                        match hello.sni {
                            Some(name) => {
                                let entry = agg.tls.entry(name.clone()).or_insert((0, false));
                                entry.0 += 1;
                                entry.1 |= hello.ech;
                                agg.tls_names_by_ip.entry(pkt.dst).or_insert(name);
                            }
                            None => agg.tls_without_name += 1,
                        }
                        buf.data = Vec::new();
                    }
                }
                if buf.data.len() > 16 * 1024 {
                    buf.done = true;
                    buf.data = Vec::new();
                }
            }
            _ => {}
        }
    })?;
    Ok(groups)
}

const KNOWN_RESOLVERS: [(&str, &str); 10] = [
    ("1.1.1.1", "Cloudflare"),
    ("1.0.0.1", "Cloudflare"),
    ("8.8.8.8", "Google"),
    ("8.8.4.4", "Google"),
    ("9.9.9.9", "Quad9"),
    ("149.112.112.112", "Quad9"),
    ("208.67.222.222", "OpenDNS"),
    ("208.67.220.220", "OpenDNS"),
    ("2606:4700:4700::1111", "Cloudflare"),
    ("2001:4860:4860::8888", "Google"),
];

/// Server names of public DNS-over-HTTPS services; seeing one in a TLS
/// handshake means the device is using encrypted DNS.
fn doh_provider(name: &str) -> Option<&'static str> {
    const PROVIDERS: [(&str, &str); 6] = [
        ("cloudflare-dns.com", "Cloudflare"),
        ("dns.google", "Google"),
        ("dns.quad9.net", "Quad9"),
        ("doh.opendns.com", "OpenDNS"),
        ("nextdns.io", "NextDNS"),
        ("dns.adguard-dns.com", "AdGuard"),
    ];
    PROVIDERS
        .iter()
        .find(|(host, _)| name == *host || name.ends_with(&format!(".{host}")))
        .map(|(_, label)| *label)
}

/// Turns raw counts into the report the UI shows.
pub fn build_report(
    agg: &Aggregate,
    platform: &str,
    interface: Option<String>,
    duration_secs: u32,
) -> PrivacyReport {
    let mut dns_queries: Vec<DnsName> = agg
        .dns
        .iter()
        .map(|(name, count)| DnsName {
            name: name.clone(),
            count: *count,
            category: category(name),
        })
        .collect();
    dns_queries.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.name.cmp(&b.name)));
    dns_queries.truncate(100);

    let mut tls_names: Vec<TlsName> = agg
        .tls
        .iter()
        .map(|(name, (count, ech))| TlsName {
            name: name.clone(),
            count: *count,
            ech: *ech,
            category: category(name),
        })
        .collect();
    tls_names.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.name.cmp(&b.name)));
    tls_names.truncate(100);

    let mut resolvers: Vec<ResolverUse> = agg
        .resolvers
        .iter()
        .map(|(ip, queries)| {
            let label = KNOWN_RESOLVERS
                .iter()
                .find(|(addr, _)| *addr == ip.to_string())
                .map(|(_, l)| (*l).to_string());
            let kind = if label.is_some() {
                "public"
            } else if classify_ip(ip) == IpScope::Public {
                "other"
            } else {
                "local"
            };
            ResolverUse {
                address: ip.to_string(),
                queries: *queries,
                kind,
                label,
            }
        })
        .collect();
    resolvers.sort_by(|a, b| {
        b.queries
            .cmp(&a.queries)
            .then_with(|| a.address.cmp(&b.address))
    });

    let destinations = destinations(agg, 25);
    let domains: HashSet<&String> = agg.dns.keys().chain(agg.tls.keys()).collect();

    let mut providers: Vec<String> = agg
        .tls
        .keys()
        .filter_map(|n| doh_provider(n))
        .map(String::from)
        .collect();
    providers.sort();
    providers.dedup();

    let mut report = PrivacyReport {
        supported: true,
        platform: platform.to_string(),
        tool: if platform == "windows" {
            "pktmon"
        } else {
            "tcpdump"
        }
        .to_string(),
        interface,
        duration_secs,
        captured_at_ms: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0),
        total_packets: agg.total_packets,
        total_bytes: agg.total_bytes,
        plaintext_dns_queries: agg.plaintext_dns,
        tls_handshakes: agg.tls.values().map(|(c, _)| *c).sum::<u32>() + agg.tls_without_name,
        quic_packets: agg.quic_packets,
        dot_packets: agg.dot_packets,
        visible_domains: domains.len() as u32,
        dns_queries,
        tls_names,
        resolvers,
        destinations,
        encrypted_dns_providers: providers,
        adult_domains: adult_domains(agg),
        virtual_machines: Vec::new(),
        findings: Vec::new(),
        error: None,
    };
    report.findings = findings(&report);
    report
}

fn category(name: &str) -> Option<&'static str> {
    crate::content_filter::category(name)
}

/// The busiest `limit` destinations, named from TLS or DNS when known.
fn destinations(agg: &Aggregate, limit: usize) -> Vec<Destination> {
    let mut out: Vec<Destination> = agg
        .dest
        .iter()
        .map(|(ip, (bytes, packets))| {
            let name = agg
                .tls_names_by_ip
                .get(ip)
                .or_else(|| agg.names.get(ip))
                .cloned();
            Destination {
                address: ip.to_string(),
                category: name.as_deref().and_then(category),
                name,
                bytes: *bytes,
                packets: *packets,
                quic: agg.quic.contains(ip),
            }
        })
        .collect();
    out.sort_by(|a, b| {
        b.bytes
            .cmp(&a.bytes)
            .then_with(|| a.address.cmp(&b.address))
    });
    out.truncate(limit);
    out
}

/// Adult sites among every name seen (DNS and TLS), sorted.
fn adult_domains(agg: &Aggregate) -> Vec<String> {
    let mut out: Vec<String> = agg
        .dns
        .keys()
        .chain(agg.tls.keys())
        .filter(|n| crate::content_filter::is_adult(n))
        .cloned()
        .collect();
    out.sort();
    out.dedup();
    out
}

/// One VM's activity from its share of a bridge capture.
pub fn vm_activity(name: String, address: IpAddr, agg: &Aggregate) -> VmActivity {
    let mut domains: HashMap<&String, u32> = HashMap::new();
    for (n, count) in &agg.dns {
        *domains.entry(n).or_default() += count;
    }
    for (n, (count, _)) in &agg.tls {
        *domains.entry(n).or_default() += count;
    }
    let mut domains: Vec<DnsName> = domains
        .into_iter()
        .map(|(n, count)| DnsName {
            name: n.clone(),
            count,
            category: category(n),
        })
        .collect();
    domains.sort_by(|a, b| {
        b.category
            .is_some()
            .cmp(&a.category.is_some())
            .then(b.count.cmp(&a.count))
            .then_with(|| a.name.cmp(&b.name))
    });
    domains.truncate(100);
    VmActivity {
        name,
        address: address.to_string(),
        bytes: agg.total_bytes,
        packets: agg.total_packets,
        domains,
        destinations: destinations(agg, 10),
        adult_domains: adult_domains(agg),
    }
}

/// Splits a VM bridge capture by VM. `vms` maps known VM addresses to names; another private
/// address that isn't the bridge itself (`x.x.x.1`) is taken as an unnamed VM.
pub fn vm_activities(
    bytes: &[u8],
    vms: &HashMap<IpAddr, String>,
) -> Result<Vec<VmActivity>, String> {
    let is_vm = |ip: &IpAddr| {
        vms.contains_key(ip)
            || match ip {
                IpAddr::V4(v4) => v4.is_private() && v4.octets()[3] != 1,
                IpAddr::V6(_) => false,
            }
    };
    let groups = analyze_grouped(bytes, |src, dst| {
        if is_vm(&src) {
            Some(src)
        } else if is_vm(&dst) {
            Some(dst)
        } else {
            None
        }
    })?;
    let mut out: Vec<VmActivity> = groups
        .iter()
        .map(|(ip, agg)| {
            vm_activity(
                vms.get(ip)
                    .cloned()
                    .unwrap_or_else(|| format!("Virtual machine {ip}")),
                *ip,
                agg,
            )
        })
        .collect();
    out.sort_by(|a, b| b.bytes.cmp(&a.bytes).then_with(|| a.name.cmp(&b.name)));
    Ok(out)
}

fn dns_fix(platform: &str) -> String {
    if platform == "windows" {
        "Settings > Network & internet > your connection > DNS server assignment > Manual, then set a provider (for example 1.1.1.1) and choose \"Encrypted only (DNS over HTTPS)\". Or turn on Secure DNS in your browser's privacy settings.".into()
    } else if platform == "linux" {
        "If your distribution uses systemd-resolved, set DNS= to a provider that supports DNS over TLS (for example 1.1.1.1#cloudflare-dns.com) and DNSOverTLS=yes in /etc/systemd/resolved.conf, then restart systemd-resolved. Or turn on \"Use secure DNS\" in your browser's privacy settings.".into()
    } else {
        "Install a DNS configuration profile that uses encrypted DNS (Cloudflare, Quad9 and NextDNS publish one), or turn on \"Use secure DNS\" in your browser's privacy settings. Changing the DNS server in System Settings alone does not encrypt it.".into()
    }
}

fn findings(r: &PrivacyReport) -> Vec<Finding> {
    let mut out = Vec::new();

    if r.total_packets == 0 {
        out.push(Finding {
            level: Level::Info,
            title: "No traffic was recorded".into(),
            detail: "Nothing went over the internet during the capture. Browse or use apps while it runs.".into(),
            remediation: None,
        });
        return out;
    }

    out.extend(adult_findings(r));

    if r.plaintext_dns_queries > 0 {
        let isp_like = r.resolvers.iter().any(|x| x.kind != "public");
        out.push(Finding {
            level: Level::High,
            title: format!("{} DNS lookups were sent unencrypted", r.plaintext_dns_queries),
            detail: if isp_like {
                "Every site and service name your devices looked up can be read by your ISP, and by anyone on your Wi-Fi or network path. DNS isn't covered by HTTPS.".into()
            } else {
                "They went to a public resolver, but unencrypted, so your ISP can still read them in transit even though it doesn't answer them.".into()
            },
            remediation: Some(dns_fix(&r.platform)),
        });
    } else if r.encrypted_dns_providers.is_empty() && r.dot_packets == 0 {
        out.push(Finding {
            level: Level::Info,
            title: "No DNS lookups seen".into(),
            detail: "Names were probably cached already, so DNS didn't need to be asked. Run again after opening a few new sites to be sure.".into(),
            remediation: None,
        });
    }

    let local: Vec<&ResolverUse> = r.resolvers.iter().filter(|x| x.kind == "local").collect();
    if !local.is_empty() {
        let list = local
            .iter()
            .map(|x| x.address.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        out.push(Finding {
            level: Level::Info,
            title: "DNS goes through your router".into(),
            detail: format!("Lookups are sent to {list} on your local network. Routers normally forward them to your ISP's resolver, so the ISP still sees them unless the router or this device encrypts DNS."),
            remediation: None,
        });
    }

    if !r.encrypted_dns_providers.is_empty() || r.dot_packets > 0 {
        let via = if r.encrypted_dns_providers.is_empty() {
            "DNS over TLS".to_string()
        } else {
            r.encrypted_dns_providers.join(", ")
        };
        out.push(Finding {
            level: Level::Good,
            title: "Encrypted DNS is in use".into(),
            detail: format!("Some lookups go through an encrypted channel ({via}). Check the unencrypted count above to see whether anything still bypasses it."),
            remediation: None,
        });
    }

    let open_names = r.tls_names.iter().filter(|n| !n.ech).count();
    if open_names > 0 {
        out.push(Finding {
            level: Level::Medium,
            title: format!("{open_names} site names are readable in HTTPS handshakes"),
            detail: "Even with encrypted DNS, the first message of a normal HTTPS connection carries the site name (SNI) in plaintext. The ISP sees which sites you connect to, but not the pages, paths, or anything you type.".into(),
            remediation: Some("A VPN or Tor hides these from the ISP (the VPN provider sees them instead). Sites using Encrypted Client Hello hide them without extra tools.".into()),
        });
    }
    if r.tls_names.iter().any(|n| n.ech) {
        out.push(Finding {
            level: Level::Good,
            title: "Some connections hide the site name (ECH)".into(),
            detail:
                "These use Encrypted Client Hello, so only the provider's generic name is visible."
                    .into(),
            remediation: None,
        });
    }

    if r.quic_packets > 0 {
        out.push(Finding {
            level: Level::Info,
            title: "QUIC (HTTP/3) traffic was seen".into(),
            detail: format!("{} QUIC packets went to {} servers. A QUIC handshake exposes the site name just like HTTPS over TCP; those names are included in the lists above.", r.quic_packets, r.destinations.iter().filter(|d| d.quic).count()),
            remediation: None,
        });
    }

    out
}

/// Adult sites, attributed to the virtual machine that visited them when it was recorded on its
/// bridge (its traffic also reaches this computer's capture after NAT), else to this computer.
fn adult_findings(r: &PrivacyReport) -> Vec<Finding> {
    let list = |names: &[String]| {
        let shown: Vec<&str> = names.iter().take(5).map(String::as_str).collect();
        let more = names.len().saturating_sub(shown.len());
        format!(
            "{}{}",
            shown.join(", "),
            if more > 0 {
                format!(" and {more} more")
            } else {
                String::new()
            }
        )
    };
    let mut out = Vec::new();
    for vm in r
        .virtual_machines
        .iter()
        .filter(|vm| !vm.adult_domains.is_empty())
    {
        out.push(Finding {
            level: Level::Medium,
            title: format!(
                "Adult sites were visited in the virtual machine \"{}\"",
                vm.name
            ),
            detail: format!(
                "{} ({}) contacted {}. Your ISP or network can see these names too.",
                vm.name,
                vm.address,
                list(&vm.adult_domains)
            ),
            remediation: None,
        });
    }
    let by_vms: HashSet<&String> = r
        .virtual_machines
        .iter()
        .flat_map(|vm| &vm.adult_domains)
        .collect();
    let own: Vec<String> = r
        .adult_domains
        .iter()
        .filter(|d| !by_vms.contains(d))
        .cloned()
        .collect();
    if !own.is_empty() {
        out.push(Finding {
            level: Level::Medium,
            title: format!(
                "{} adult {} contacted from this computer",
                own.len(),
                if own.len() == 1 {
                    "site was"
                } else {
                    "sites were"
                }
            ),
            detail: format!(
                "Contacted: {}. Your ISP or network can see these names.",
                list(&own)
            ),
            remediation: None,
        });
    }
    out
}

// ---------- Capture orchestration ----------

static CAPTURING: AtomicBool = AtomicBool::new(false);

struct CaptureGuard;
impl CaptureGuard {
    fn acquire() -> Option<CaptureGuard> {
        CAPTURING
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .ok()
            .map(|_| CaptureGuard)
    }
}
impl Drop for CaptureGuard {
    fn drop(&mut self) {
        CAPTURING.store(false, Ordering::Release);
    }
}

/// Deletes the capture folder on every exit path: the file is a record of
/// everything the user looked at.
struct TempDir(PathBuf);
impl TempDir {
    fn create() -> Result<TempDir, String> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "desktop-analyser-capture-{}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir(&dir)
            .map_err(|e| format!("Couldn't create a temporary folder: {e}"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
        }
        Ok(TempDir(dir))
    }
    fn path(&self) -> &Path {
        &self.0
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Records for `seconds` (clamped to 10–60), analyses and returns the report.
/// Failures come back inside the report so the UI can show them in place.
pub fn run_capture(seconds: u32) -> PrivacyReport {
    let platform = info().platform;
    let seconds = seconds.clamp(MIN_SECONDS, MAX_SECONDS);
    let failed = |message: String| PrivacyReport {
        supported: platform != "other",
        platform: platform.to_string(),
        duration_secs: seconds,
        error: Some(message),
        ..Default::default()
    };

    let Some(_guard) = CaptureGuard::acquire() else {
        return failed("A capture is already running.".into());
    };
    let dir = match TempDir::create() {
        Ok(dir) => dir,
        Err(e) => return failed(e),
    };

    let captured = match platform {
        "macos" => mac::capture(dir.path(), seconds),
        "linux" => linux::capture(dir.path(), seconds)
            .map(|(file, interface)| (file, interface, Vec::new())),
        "windows" => windows::capture(dir.path(), seconds)
            .map(|(file, interface)| (file, interface, Vec::new())),
        _ => Err(info().note),
    };
    let (file, interface, vm_files) = match captured {
        Ok(result) => result,
        Err(e) => return failed(e),
    };

    let bytes = match std::fs::read(&file) {
        Ok(bytes) => bytes,
        Err(e) => return failed(format!("The capture produced no file: {e}")),
    };
    match analyze(&bytes) {
        Ok(agg) => {
            let mut report = build_report(&agg, platform, interface.clone(), seconds);
            if !vm_files.is_empty() {
                let names: HashMap<IpAddr, String> = crate::macos::vms::list()
                    .into_iter()
                    .filter_map(|vm| Some((vm.ip.as_deref()?.parse().ok()?, vm.name)))
                    .collect();
                for vm_file in &vm_files {
                    // A VM capture that can't be read only loses the per-VM view.
                    if let Ok(activities) = std::fs::read(vm_file)
                        .map_err(|e| e.to_string())
                        .and_then(|b| vm_activities(&b, &names))
                    {
                        report.virtual_machines.extend(activities);
                    }
                }
                report.findings = findings(&report);
            }
            if let Some(name) = &interface {
                if is_tunnel_interface(name) {
                    report.findings.insert(
                        0,
                        Finding {
                            level: Level::Info,
                            title: format!("Your traffic leaves through a tunnel ({name})"),
                            detail: "A VPN or tunnel is the default route, so this capture shows traffic before it was encrypted into the tunnel. Your ISP only sees the VPN's encrypted stream, but the VPN provider sees what's listed here.".into(),
                            remediation: None,
                        },
                    );
                }
            }
            report
        }
        Err(e) => failed(e),
    }
}

fn is_tunnel_interface(name: &str) -> bool {
    ["utun", "ipsec", "ppp", "wg", "tun", "tap"]
        .iter()
        .any(|p| name.starts_with(p))
}

#[cfg(test)]
mod tests;
