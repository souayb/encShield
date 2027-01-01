//! Which app is talking to which remote host, with heuristics that surface
//! suspicious traffic (unsigned binaries, programs running from Temp or
//! Downloads, raw-IP connections, unusual ports).
//!
//! Sources, all readable without administrator rights:
//! - `netstat -ano` for sockets and owning PIDs. It's fast enough to poll
//!   every few seconds, and the parser only relies on the parts of its
//!   output that aren't localized: the `TCP`/`UDP` prefix, addresses and PID.
//! - The Windows DNS client cache, which maps a remote IP back to the host
//!   name the app actually looked up (`api.example.com`). That's far more
//!   telling than a reverse-DNS name like `ec2-1-2-3-4.compute.amazonaws.com`.
//!   Names are remembered for the whole session because cache entries expire.
//! - Authenticode signatures of each process executable, checked once per path.
//!
//! On macOS, sockets come from `nettop` and signatures from `codesign`
//! (`crate::macos::network`). macOS has no readable DNS cache, so host names
//! aren't known there and the raw-IP heuristic is skipped.
//!
//! Polling only sees connections that are open at the moment of the sample,
//! so very short calls can be missed.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use sysinfo::{Pid, ProcessesToUpdate, System};

use crate::powershell;
use crate::security::one_or_many;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Socket {
    pub protocol: &'static str,
    pub local_ip: IpAddr,
    pub local_port: u16,
    /// `None` for UDP endpoints and listening TCP sockets.
    pub remote: Option<(IpAddr, u16)>,
    /// netstat's state column. It's localized on non-English Windows, so it's
    /// for display only and never used for logic.
    pub state: String,
    pub pid: u32,
}

#[derive(Debug, Serialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum IpScope {
    Public,
    Private,
    Loopback,
    LinkLocal,
    Multicast,
    Unspecified,
}

#[derive(Debug, Serialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "camelCase")]
pub enum Severity {
    Info,
    Medium,
    High,
}

#[derive(Debug, Serialize, Clone, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Flag {
    pub code: &'static str,
    pub severity: Severity,
    pub message: String,
}

#[derive(Debug, Serialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct SignatureInfo {
    /// Authenticode status: `Valid`, `NotSigned`, `HashMismatch`, ...
    pub status: String,
    pub signer: Option<String>,
}

#[derive(Debug, Serialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct ConnectionView {
    pub id: String,
    pub protocol: String,
    pub state: String,
    pub local_address: String,
    pub local_port: u16,
    pub remote_address: String,
    pub remote_port: u16,
    pub remote_scope: IpScope,
    /// Host names this IP was resolved from (DNS cache), best first.
    pub remote_hosts: Vec<String>,
    /// Names among `remote_hosts` on the bundled adult-site list (`content_filter`).
    pub adult_hosts: Vec<String>,
    pub service: Option<&'static str>,
    pub pid: u32,
    pub process_name: String,
    pub exe_path: Option<String>,
    pub signature: Option<SignatureInfo>,
    pub flags: Vec<Flag>,
}

#[derive(Debug, Serialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct ListenerView {
    pub protocol: String,
    pub state: String,
    pub address: String,
    pub port: u16,
    /// Bound to every interface (0.0.0.0 / ::), so reachable from the network
    /// unless the firewall blocks it.
    pub all_interfaces: bool,
    pub service: Option<&'static str>,
    pub pid: u32,
    pub process_name: String,
    pub exe_path: Option<String>,
}

/// A virtual machine on a shared or bridged network (macOS vmnet). Its traffic has no socket on
/// this computer, so it isn't in `connections`; only its volume can be measured without capturing.
#[derive(Debug, Serialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct VmTraffic {
    #[serde(flatten)]
    pub vm: crate::macos::vms::VirtualMachine,
    /// Download / upload rate since the previous snapshot (bytes per second); `None` on the first.
    pub rx_per_sec: Option<f64>,
    pub tx_per_sec: Option<f64>,
}

#[derive(Debug, Serialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct NetworkSnapshot {
    pub supported: bool,
    pub captured_at_ms: u64,
    pub connections: Vec<ConnectionView>,
    pub listeners: Vec<ListenerView>,
    pub dns_names_known: usize,
    /// Where connection names come from, and the macOS watcher's state.
    pub site_names: SiteNames,
    /// macOS: VMs whose traffic the kernel forwards for them (see `VmTraffic`).
    pub virtual_machines: Vec<VmTraffic>,
    pub error: Option<String>,
}

#[derive(Debug, Serialize, Clone, Default)]
#[serde(rename_all = "camelCase")]
pub struct SiteNames {
    /// `dnsCache` (Windows), `watcher` (macOS, while it runs) or `none`.
    pub source: &'static str,
    /// The site-name watcher can be started here (macOS).
    pub watcher_available: bool,
    pub watcher: Option<crate::macos::site_watch::WatchStatus>,
}

/// Long-lived sampler that keeps the DNS and signature caches between polls.
pub struct NetworkMonitor {
    sys: System,
    /// Remote IP -> every host name seen resolving to it this session.
    /// Filled by a background thread: reading the DNS cache takes 2-10 s
    /// (PowerShell + CIM start-up), far longer than a poll should block.
    dns: Arc<Mutex<DnsMap>>,
    dns_refreshing: Arc<AtomicBool>,
    dns_refreshed: Option<Instant>,
    signatures: HashMap<String, SignatureInfo>,
    /// macOS: `codesign --verify` hashes the whole binary (seconds for large
    /// apps), so checks run on a background thread and land here.
    pending_signatures: Arc<Mutex<Vec<(String, SignatureInfo)>>>,
    signatures_checking: Arc<AtomicBool>,
    /// VM interface → (received, sent, when), for rates between snapshots.
    vm_counters: HashMap<String, (u64, u64, Instant)>,
    /// macOS: the background site-name watcher, while it runs.
    site_watch: Option<crate::macos::site_watch::SiteWatch>,
    /// The last watcher's status after it stopped, so its error stays visible.
    site_watch_last: Option<crate::macos::site_watch::WatchStatus>,
}

const DNS_REFRESH_INTERVAL: Duration = Duration::from_secs(15);
const NETSTAT_TIMEOUT: Duration = Duration::from_secs(10);
/// Bounds how long a single poll can spend checking new executables.
const MAX_SIGNATURE_CHECKS_PER_POLL: usize = 25;

impl Default for NetworkMonitor {
    fn default() -> Self {
        Self::new()
    }
}

impl NetworkMonitor {
    pub fn new() -> Self {
        Self {
            sys: System::new(),
            dns: Arc::default(),
            dns_refreshing: Arc::default(),
            dns_refreshed: None,
            signatures: HashMap::new(),
            pending_signatures: Arc::default(),
            signatures_checking: Arc::default(),
            vm_counters: HashMap::new(),
            site_watch: None,
            site_watch_last: None,
        }
    }

    fn refresh_dns_in_background(&mut self) {
        let stale = self
            .dns_refreshed
            .map_or(true, |t| t.elapsed() >= DNS_REFRESH_INTERVAL);
        if !stale || self.dns_refreshing.swap(true, Ordering::AcqRel) {
            return;
        }
        self.dns_refreshed = Some(Instant::now());
        let (dns, refreshing) = (self.dns.clone(), self.dns_refreshing.clone());
        std::thread::spawn(move || {
            // A failed read only loses host names, never the snapshot.
            if let Ok(entries) = read_dns_cache() {
                merge_dns(&mut lock(&dns), entries);
            }
            refreshing.store(false, Ordering::Release);
        });
    }

    /// The address → names map the site-name watcher adds to (shared, so it can run unlocked).
    pub fn dns_handle(&self) -> Arc<Mutex<DnsMap>> {
        self.dns.clone()
    }

    /// Takes over a started watcher (started outside the monitor's lock: it waits for a password).
    pub fn install_site_watch(&mut self, watch: crate::macos::site_watch::SiteWatch) {
        self.stop_site_watch();
        self.site_watch_last = None;
        self.site_watch = Some(watch);
    }

    pub fn stop_site_watch(&mut self) {
        if let Some(mut watch) = self.site_watch.take() {
            watch.stop();
            let mut last = watch.status();
            last.error = None;
            self.site_watch_last = Some(last);
        }
    }

    fn site_names(&mut self, os: &str) -> SiteNames {
        if os == "windows" {
            return SiteNames {
                source: "dnsCache",
                watcher_available: false,
                watcher: None,
            };
        }
        let available = os == "macos";
        match &self.site_watch {
            Some(w) if w.is_running() => SiteNames {
                source: "watcher",
                watcher_available: available,
                watcher: Some(w.status()),
            },
            Some(w) => {
                // It stopped by itself (network change, watchdog): keep its error for the page.
                let last = w.status();
                self.site_watch = None;
                self.site_watch_last = Some(last.clone());
                SiteNames {
                    source: "none",
                    watcher_available: available,
                    watcher: Some(last),
                }
            }
            None => SiteNames {
                source: "none",
                watcher_available: available,
                watcher: self.site_watch_last.clone(),
            },
        }
    }

    pub fn snapshot(&mut self) -> NetworkSnapshot {
        let captured_at_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        let os = std::env::consts::OS;
        if os != "windows" && os != "macos" {
            return NetworkSnapshot {
                supported: false,
                captured_at_ms,
                connections: vec![],
                listeners: vec![],
                dns_names_known: 0,
                site_names: SiteNames::default(),
                virtual_machines: vec![],
                error: Some(
                    "Network monitoring is currently available on Windows and macOS".into(),
                ),
            };
        }
        let site_names = self.site_names(os);

        let read = if os == "macos" {
            crate::macos::network::read_sockets()
        } else {
            powershell::run_hidden("netstat.exe", &["-ano"], &[], NETSTAT_TIMEOUT)
                .map(|output| parse_netstat(&output))
        };
        let sockets = match read {
            Ok(sockets) => sockets,
            Err(error) => {
                return NetworkSnapshot {
                    supported: true,
                    captured_at_ms,
                    connections: vec![],
                    listeners: vec![],
                    dns_names_known: 0,
                    site_names,
                    virtual_machines: vec![],
                    error: Some(error),
                }
            }
        };

        if os == "windows" {
            self.refresh_dns_in_background();
        }

        let pids: Vec<Pid> = sockets
            .iter()
            .map(|s| Pid::from_u32(s.pid))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        self.sys
            .refresh_processes(ProcessesToUpdate::Some(&pids), true);
        let processes: HashMap<u32, (String, Option<String>)> = pids
            .iter()
            .map(|pid| {
                let info = match self.sys.process(*pid) {
                    Some(p) => (
                        p.name().to_string_lossy().to_string(),
                        p.exe().map(|e| e.to_string_lossy().to_string()),
                    ),
                    None => (fallback_process_name(pid.as_u32()), None),
                };
                (pid.as_u32(), info)
            })
            .collect();

        // Only executables with remote connections are worth a signature check.
        let unchecked: Vec<String> = sockets
            .iter()
            .filter(|s| s.remote.is_some())
            .filter_map(|s| processes.get(&s.pid).and_then(|(_, exe)| exe.clone()))
            .filter(|exe| !self.signatures.contains_key(exe))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .take(MAX_SIGNATURE_CHECKS_PER_POLL)
            .collect();
        if os == "macos" {
            let finished = std::mem::take(
                &mut *self
                    .pending_signatures
                    .lock()
                    .unwrap_or_else(|p| p.into_inner()),
            );
            self.signatures.extend(finished);
            let unchecked: Vec<String> = unchecked
                .into_iter()
                .filter(|exe| !self.signatures.contains_key(exe))
                .collect();
            if !unchecked.is_empty() && !self.signatures_checking.swap(true, Ordering::AcqRel) {
                let (pending, checking) = (
                    self.pending_signatures.clone(),
                    self.signatures_checking.clone(),
                );
                std::thread::spawn(move || {
                    let results = crate::macos::network::check_signatures(&unchecked);
                    pending
                        .lock()
                        .unwrap_or_else(|p| p.into_inner())
                        .extend(results);
                    checking.store(false, Ordering::Release);
                });
            }
        } else if !unchecked.is_empty() {
            // A failed check only loses the "unsigned" flag, not the snapshot.
            if let Ok(results) = check_signatures(&unchecked) {
                self.signatures.extend(results);
            }
        }

        let dns = lock(&self.dns);
        let mut connections = Vec::new();
        let mut listeners = Vec::new();
        // PID 0 owns only closed (TIME_WAIT) sockets whose process is gone;
        // showing them as "System Idle Process" traffic would be misleading.
        for socket in sockets.iter().filter(|s| s.pid != 0) {
            let (process_name, exe_path) = processes
                .get(&socket.pid)
                .cloned()
                .unwrap_or_else(|| (fallback_process_name(socket.pid), None));
            match socket.remote {
                Some((remote_ip, remote_port)) => {
                    let remote_scope = classify_ip(&remote_ip);
                    let remote_hosts = dns.get(&remote_ip).map(rank_host_names).unwrap_or_default();
                    let signature = exe_path
                        .as_ref()
                        .and_then(|exe| self.signatures.get(exe))
                        .cloned();
                    let mut flags = connection_flags(
                        remote_scope,
                        remote_port,
                        &remote_hosts,
                        exe_path.as_deref(),
                        signature.as_ref(),
                    );
                    if os != "windows" {
                        // Only Windows' DNS cache sees every lookup. The macOS watcher starts
                        // mid-session and can't see encrypted DNS, so a missing name proves nothing.
                        flags.retain(|f| f.code != "raw-ip");
                    }
                    connections.push(ConnectionView {
                        id: format!(
                            "{}|{}|{}|{}|{}",
                            socket.protocol, socket.local_port, remote_ip, remote_port, socket.pid
                        ),
                        protocol: socket.protocol.into(),
                        state: socket.state.clone(),
                        local_address: socket.local_ip.to_string(),
                        local_port: socket.local_port,
                        remote_address: remote_ip.to_string(),
                        remote_port,
                        remote_scope,
                        adult_hosts: remote_hosts
                            .iter()
                            .filter(|h| crate::content_filter::is_adult(h))
                            .cloned()
                            .collect(),
                        remote_hosts,
                        service: service_name(remote_port),
                        pid: socket.pid,
                        process_name,
                        exe_path,
                        signature,
                        flags,
                    });
                }
                None => listeners.push(ListenerView {
                    protocol: socket.protocol.into(),
                    state: socket.state.clone(),
                    address: socket.local_ip.to_string(),
                    port: socket.local_port,
                    all_interfaces: socket.local_ip.is_unspecified(),
                    service: service_name(socket.local_port),
                    pid: socket.pid,
                    process_name,
                    exe_path,
                }),
            }
        }
        listeners.sort_by(|a, b| {
            (a.port, &a.protocol, &a.address).cmp(&(b.port, &b.protocol, &b.address))
        });
        listeners.dedup_by(|a, b| {
            a.port == b.port && a.protocol == b.protocol && a.address == b.address && a.pid == b.pid
        });

        let dns_names_known = dns.values().map(BTreeSet::len).sum();
        drop(dns);
        NetworkSnapshot {
            supported: true,
            captured_at_ms,
            connections,
            listeners,
            dns_names_known,
            site_names,
            virtual_machines: if os == "macos" {
                self.vm_traffic(crate::macos::vms::list())
            } else {
                vec![]
            },
            error: None,
        }
    }

    /// Adds rates to the VM list from the byte counters of the previous snapshot.
    fn vm_traffic(&mut self, vms: Vec<crate::macos::vms::VirtualMachine>) -> Vec<VmTraffic> {
        let now = Instant::now();
        let mut seen = HashMap::new();
        let out = vms
            .into_iter()
            .map(|vm| {
                let key = format!("{}|{}", vm.interface, vm.mac);
                let rates = self.vm_counters.get(&key).and_then(|(rx, tx, at)| {
                    let seconds = now.duration_since(*at).as_secs_f64();
                    // A counter that went backwards means the interface was recreated (VM restarted).
                    (seconds > 0.0 && vm.rx_bytes >= *rx && vm.tx_bytes >= *tx).then(|| {
                        (
                            (vm.rx_bytes - rx) as f64 / seconds,
                            (vm.tx_bytes - tx) as f64 / seconds,
                        )
                    })
                });
                seen.insert(key, (vm.rx_bytes, vm.tx_bytes, now));
                VmTraffic {
                    rx_per_sec: rates.map(|r| r.0),
                    tx_per_sec: rates.map(|r| r.1),
                    vm,
                }
            })
            .collect();
        self.vm_counters = seen;
        out
    }
}

fn fallback_process_name(pid: u32) -> String {
    match pid {
        0 => "System Idle Process".into(),
        4 => "System".into(),
        _ => format!("PID {pid}"),
    }
}

/// Parses `netstat -ano`. Lines that don't start with `TCP`/`UDP` (headers,
/// which are localized) are skipped. The state column is optional (UDP has
/// none) and the PID is always the last column.
pub fn parse_netstat(output: &str) -> Vec<Socket> {
    output
        .lines()
        .filter_map(|line| {
            let cols: Vec<&str> = line.split_whitespace().collect();
            let protocol = match cols.first().copied() {
                Some("TCP") => "TCP",
                Some("UDP") => "UDP",
                _ => return None,
            };
            if cols.len() < 4 {
                return None;
            }
            let pid: u32 = cols.last()?.parse().ok()?;
            let (local_ip, local_port) = parse_endpoint(cols[1])?;
            let remote =
                parse_endpoint(cols[2]).filter(|(ip, port)| !ip.is_unspecified() && *port != 0);
            let state = if cols.len() >= 5 {
                cols[3..cols.len() - 1].join(" ")
            } else {
                String::new()
            };
            Some(Socket {
                protocol,
                local_ip,
                local_port,
                remote,
                state,
                pid,
            })
        })
        .collect()
}

/// `1.2.3.4:443`, `[::1]:5000`, `[fe80::1%12]:123`; `*:*` yields `None`.
fn parse_endpoint(text: &str) -> Option<(IpAddr, u16)> {
    let (host, port) = if let Some(rest) = text.strip_prefix('[') {
        let (host, port) = rest.split_once("]:")?;
        (host, port)
    } else {
        text.rsplit_once(':')?
    };
    let host = host.split('%').next()?; // drop IPv6 zone index
    Some((host.parse().ok()?, port.parse().ok()?))
}

pub fn classify_ip(ip: &IpAddr) -> IpScope {
    match ip {
        IpAddr::V4(v4) => classify_v4(v4),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => classify_v4(&v4),
            None => classify_v6(v6),
        },
    }
}

fn classify_v4(ip: &Ipv4Addr) -> IpScope {
    let [a, b, ..] = ip.octets();
    if ip.is_unspecified() {
        IpScope::Unspecified
    } else if ip.is_loopback() {
        IpScope::Loopback
    } else if ip.is_link_local() {
        IpScope::LinkLocal
    } else if ip.is_multicast() || ip.is_broadcast() {
        IpScope::Multicast
    } else if ip.is_private() || (a == 100 && (64..128).contains(&b)) {
        // 100.64.0.0/10 is carrier-grade NAT / Tailscale: not the public internet.
        IpScope::Private
    } else {
        IpScope::Public
    }
}

fn classify_v6(ip: &Ipv6Addr) -> IpScope {
    let first = ip.segments()[0];
    if ip.is_unspecified() {
        IpScope::Unspecified
    } else if ip.is_loopback() {
        IpScope::Loopback
    } else if ip.is_multicast() {
        IpScope::Multicast
    } else if first & 0xffc0 == 0xfe80 {
        IpScope::LinkLocal
    } else if first & 0xfe00 == 0xfc00 {
        IpScope::Private // unique local, fc00::/7
    } else {
        IpScope::Public
    }
}

pub fn service_name(port: u16) -> Option<&'static str> {
    Some(match port {
        20 | 21 => "FTP",
        22 => "SSH",
        23 => "Telnet",
        25 | 465 | 587 => "SMTP",
        53 => "DNS",
        80 => "HTTP",
        110 | 995 => "POP3",
        123 => "NTP",
        135 => "RPC",
        137..=139 => "NetBIOS",
        143 | 993 => "IMAP",
        389 | 636 => "LDAP",
        443 => "HTTPS",
        445 => "SMB",
        853 => "DNS over TLS",
        1433 => "SQL Server",
        1900 => "SSDP",
        3306 => "MySQL",
        3389 => "Remote Desktop",
        5353 => "mDNS",
        5355 => "LLMNR",
        5432 => "PostgreSQL",
        5985 | 5986 => "WinRM",
        6379 => "Redis",
        8080 | 8000 | 8888 => "HTTP (alt)",
        8443 => "HTTPS (alt)",
        _ => return None,
    })
}

/// Ports normal desktop software uses to reach the internet. Anything else to
/// a public address is worth a look, not necessarily bad.
fn is_common_outbound_port(port: u16) -> bool {
    matches!(port, 80 | 443 | 53 | 853 | 123 | 22 | 465 | 587 | 993 | 995 | 143 | 3478 | 5223 | 5228 | 8080 | 8443)
        // Microsoft Teams / WebRTC media relays.
        || (3478..=3481).contains(&port)
}

pub fn connection_flags(
    scope: IpScope,
    remote_port: u16,
    remote_hosts: &[String],
    exe_path: Option<&str>,
    signature: Option<&SignatureInfo>,
) -> Vec<Flag> {
    let mut flags = Vec::new();
    if scope != IpScope::Public {
        return flags; // local traffic is out of scope for "weird API calls"
    }

    if let Some(sig) = signature {
        let flag = match sig.status.as_str() {
            "Valid" | "Unknown" => None,
            "NotSigned" => Some((
                Severity::Medium,
                "Executable is not digitally signed".to_string(),
            )),
            // macOS: local builds and many Homebrew tools. Signed, but nobody vouches for it.
            "AdHoc" => Some((
                Severity::Info,
                "Executable is signed ad hoc, with no publisher identity".to_string(),
            )),
            "HashMismatch" | "Invalid" => Some((
                Severity::High,
                "Executable's signature doesn't match its contents (possibly tampered)".to_string(),
            )),
            other => Some((
                Severity::High,
                format!("Executable signature is not valid ({other})"),
            )),
        };
        if let Some((severity, message)) = flag {
            flags.push(Flag {
                code: "unsigned",
                severity,
                message,
            });
        }
    }

    if let Some(exe) = exe_path {
        let lower = exe.to_lowercase().replace('/', "\\");
        let dirs: &[&str] = if exe.starts_with('/') {
            &[
                "\\downloads\\",
                "\\.trash\\",
                "\\users\\shared\\",
                "\\tmp\\",
                "\\private\\var\\tmp\\",
            ]
        } else {
            &[
                "\\appdata\\local\\temp\\",
                "\\windows\\temp\\",
                "\\downloads\\",
                "\\$recycle.bin\\",
                "\\users\\public\\",
            ]
        };
        let suspicious_dir = dirs.iter().find(|dir| lower.contains(*dir));
        if let Some(dir) = suspicious_dir {
            flags.push(Flag {
                code: "suspicious-location",
                severity: Severity::High,
                message: format!(
                    "Running from a user-writable folder ({})",
                    dir.trim_matches('\\')
                ),
            });
        }
    }

    if remote_hosts.is_empty() {
        flags.push(Flag {
            code: "raw-ip",
            severity: Severity::Info,
            message: "Connected by IP address with no matching DNS lookup".into(),
        });
    }

    if !is_common_outbound_port(remote_port) {
        flags.push(Flag {
            code: "unusual-port",
            severity: Severity::Medium,
            message: format!(
                "Uncommon remote port {remote_port}{}",
                service_name(remote_port)
                    .map(|s| format!(" ({s})"))
                    .unwrap_or_default()
            ),
        });
    }

    flags
}

/// Prefers real names over CDN plumbing (`*.akamaiedge.net`, ...), which
/// shows up in the DNS cache as CNAME targets for the same IP.
fn rank_host_names(names: &BTreeSet<String>) -> Vec<String> {
    const PLUMBING: [&str; 8] = [
        "akamaiedge.net",
        "akamai.net",
        "edgekey.net",
        "edgesuite.net",
        "cloudfront.net",
        "trafficmanager.net",
        "azurefd.net",
        "fastly.net",
    ];
    let mut ranked: Vec<String> = names.iter().cloned().collect();
    ranked.sort_by_key(|n| PLUMBING.iter().any(|p| n.ends_with(p)));
    ranked
}

#[derive(Debug, Deserialize)]
struct DnsEntry {
    name: String,
    ip: String,
}

fn read_dns_cache() -> Result<Vec<(String, IpAddr)>, String> {
    // Type 1 = A, 28 = AAAA. `Entry` is the name the app asked for; `Data`
    // the address it got, after following any CNAMEs.
    const SCRIPT: &str = include_str!("../scripts/dns-cache.ps1");
    let output = powershell::run_script(SCRIPT, &[], powershell::DEFAULT_TIMEOUT)?;
    parse_dns_cache(&output)
}

pub fn parse_dns_cache(json: &str) -> Result<Vec<(String, IpAddr)>, String> {
    #[derive(Deserialize)]
    struct Wrapper(#[serde(deserialize_with = "one_or_many")] Vec<DnsEntry>);
    let Wrapper(entries) =
        serde_json::from_str(json).map_err(|e| format!("Could not parse DNS cache: {e}"))?;
    Ok(entries
        .into_iter()
        .filter_map(|e| {
            Some((
                e.name.trim_end_matches('.').to_lowercase(),
                e.ip.parse().ok()?,
            ))
        })
        .collect())
}

pub type DnsMap = HashMap<IpAddr, BTreeSet<String>>;

/// Adds names the site-name watcher learned.
pub fn learn_names(dns: &Mutex<DnsMap>, names: Vec<(String, IpAddr)>) {
    merge_dns(&mut lock(dns), names);
}

fn lock(dns: &Mutex<DnsMap>) -> std::sync::MutexGuard<'_, DnsMap> {
    dns.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn merge_dns(dns: &mut DnsMap, entries: Vec<(String, IpAddr)>) {
    for (name, ip) in entries {
        dns.entry(ip).or_default().insert(name);
    }
}

#[derive(Debug, Deserialize)]
struct RawSignature {
    path: String,
    status: String,
    signer: Option<String>,
}

fn check_signatures(paths: &[String]) -> Result<Vec<(String, SignatureInfo)>, String> {
    // Paths arrive via the environment, never interpolated into the script.
    // Windows paths can't contain '|', so it's a safe separator.
    const SCRIPT: &str = include_str!("../scripts/signatures.ps1");
    let joined = paths.join("|");
    let output = powershell::run_script(
        SCRIPT,
        &[("ENC_PATHS", joined.as_str())],
        powershell::DEFAULT_TIMEOUT,
    )?;
    parse_signatures(&output)
}

pub fn parse_signatures(json: &str) -> Result<Vec<(String, SignatureInfo)>, String> {
    #[derive(Deserialize)]
    struct Wrapper(#[serde(deserialize_with = "one_or_many")] Vec<RawSignature>);
    let Wrapper(raw) =
        serde_json::from_str(json).map_err(|e| format!("Could not parse signatures: {e}"))?;
    Ok(raw
        .into_iter()
        .map(|r| {
            (
                r.path,
                SignatureInfo {
                    status: r.status,
                    signer: r.signer.filter(|s| !s.is_empty()),
                },
            )
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "
Active Connections

  Proto  Local Address          Foreign Address        State           PID
  TCP    0.0.0.0:135            0.0.0.0:0              LISTENING       1932
  TCP    10.0.0.5:52144         160.79.104.10:443      ESTABLISHED     9340
  TCP    127.0.0.1:49671        127.0.0.1:49672        ESTABLISHED     9340
  TCP    [::]:445               [::]:0                 LISTENING       4
  TCP    [2a01:db8::5]:50000    [2606:4700::1111]:443  TIME_WAIT       0
  UDP    0.0.0.0:53             *:*                                    5084
  UDP    [fe80::1%12]:1900      *:*                                    7000
";

    #[test]
    fn parses_tcp_udp_ipv4_and_ipv6_lines() {
        let sockets = parse_netstat(SAMPLE);
        assert_eq!(sockets.len(), 7);

        let established = &sockets[1];
        assert_eq!(established.protocol, "TCP");
        assert_eq!(
            established.remote,
            Some(("160.79.104.10".parse().unwrap(), 443))
        );
        assert_eq!(established.state, "ESTABLISHED");
        assert_eq!(established.pid, 9340);

        assert_eq!(sockets[0].remote, None, "listening sockets have no remote");
        assert_eq!(sockets[3].local_ip, "::".parse::<IpAddr>().unwrap());
        assert_eq!(
            sockets[4].remote,
            Some(("2606:4700::1111".parse().unwrap(), 443))
        );

        let udp = &sockets[6];
        assert_eq!(udp.protocol, "UDP");
        assert_eq!(udp.remote, None);
        assert_eq!(udp.state, "");
        assert_eq!(udp.local_ip, "fe80::1".parse::<IpAddr>().unwrap());
    }

    #[test]
    fn localized_headers_and_states_do_not_break_parsing() {
        let german = "Aktive Verbindungen\n  Proto  Lokale Adresse  Remoteadresse  Status  PID\n  TCP  0.0.0.0:135  0.0.0.0:0  ABHÖREN  1932\n";
        let sockets = parse_netstat(german);
        assert_eq!(sockets.len(), 1);
        assert_eq!(sockets[0].remote, None);
        assert_eq!(sockets[0].pid, 1932);
    }

    #[test]
    fn classifies_address_scopes() {
        let scope = |s: &str| classify_ip(&s.parse().unwrap());
        assert_eq!(scope("8.8.8.8"), IpScope::Public);
        assert_eq!(scope("192.168.1.10"), IpScope::Private);
        assert_eq!(scope("172.20.0.1"), IpScope::Private);
        assert_eq!(scope("100.100.1.1"), IpScope::Private);
        assert_eq!(scope("127.0.0.1"), IpScope::Loopback);
        assert_eq!(scope("169.254.3.4"), IpScope::LinkLocal);
        assert_eq!(scope("239.255.255.250"), IpScope::Multicast);
        assert_eq!(scope("::1"), IpScope::Loopback);
        assert_eq!(scope("fe80::1"), IpScope::LinkLocal);
        assert_eq!(scope("fd12::1"), IpScope::Private);
        assert_eq!(scope("2606:4700::1111"), IpScope::Public);
        assert_eq!(scope("::ffff:10.1.2.3"), IpScope::Private);
    }

    #[test]
    fn flags_unsigned_temp_binaries_on_odd_ports() {
        let unsigned = SignatureInfo {
            status: "NotSigned".into(),
            signer: None,
        };
        let flags = connection_flags(
            IpScope::Public,
            4444,
            &[],
            Some(r"C:\Users\me\AppData\Local\Temp\x\payload.exe"),
            Some(&unsigned),
        );
        let codes: Vec<_> = flags.iter().map(|f| f.code).collect();
        assert_eq!(
            codes,
            ["unsigned", "suspicious-location", "raw-ip", "unusual-port"]
        );
    }

    #[test]
    fn signed_app_calling_a_named_https_host_is_clean() {
        let valid = SignatureInfo {
            status: "Valid".into(),
            signer: Some("Microsoft Corporation".into()),
        };
        let flags = connection_flags(
            IpScope::Public,
            443,
            &["api.example.com".to_string()],
            Some(r"C:\Program Files\App\app.exe"),
            Some(&valid),
        );
        assert!(flags.is_empty(), "{flags:?}");
    }

    #[test]
    fn local_traffic_is_never_flagged() {
        assert!(connection_flags(IpScope::Loopback, 4444, &[], None, None).is_empty());
        assert!(connection_flags(IpScope::Private, 31337, &[], None, None).is_empty());
    }

    #[test]
    fn parses_dns_cache_and_ranks_cdn_names_last() {
        let json = r#"[{"name":"e1234.dscb.akamaiedge.net","ip":"1.2.3.4"},{"name":"API.Example.com.","ip":"1.2.3.4"},{"name":"bad","ip":"not-an-ip"}]"#;
        let mut dns = HashMap::new();
        merge_dns(&mut dns, parse_dns_cache(json).unwrap());
        let names = rank_host_names(&dns[&"1.2.3.4".parse::<IpAddr>().unwrap()]);
        assert_eq!(names, ["api.example.com", "e1234.dscb.akamaiedge.net"]);
    }

    #[test]
    fn parses_signature_results_including_a_single_collapsed_object() {
        let json = r#"{"path":"C:\\a.exe","status":"NotSigned","signer":null}"#;
        let parsed = parse_signatures(json).unwrap();
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].1.status, "NotSigned");
    }
}
