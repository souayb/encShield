use super::*;
use std::net::Ipv4Addr;

// ---------- Synthetic packet builders ----------

fn dns_query(name: &str) -> Vec<u8> {
    let mut m = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in name.split('.') {
        m.push(label.len() as u8);
        m.extend_from_slice(label.as_bytes());
    }
    m.extend_from_slice(&[0, 0, 1, 0, 1]);
    m
}

/// Response to `name` with one A record, using a compression pointer for the answer name.
fn dns_response(name: &str, ip: [u8; 4]) -> Vec<u8> {
    let mut m = dns_query(name);
    m[2] = 0x81;
    m[3] = 0x80;
    m[7] = 1;
    m.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
    m.extend_from_slice(&ip);
    m
}

fn client_hello(sni: Option<&str>, ech: bool, pad_before_sni: usize) -> Vec<u8> {
    let mut exts = Vec::new();
    if pad_before_sni > 0 {
        // Chrome randomizes extension order, so a big extension can precede the SNI.
        exts.extend_from_slice(&[0x00, 0x15]);
        exts.extend_from_slice(&(pad_before_sni as u16).to_be_bytes());
        exts.extend(std::iter::repeat_n(0u8, pad_before_sni));
    }
    if let Some(name) = sni {
        let n = name.len() as u16;
        exts.extend_from_slice(&[0, 0]);
        exts.extend_from_slice(&(n + 5).to_be_bytes());
        exts.extend_from_slice(&(n + 3).to_be_bytes());
        exts.push(0);
        exts.extend_from_slice(&n.to_be_bytes());
        exts.extend_from_slice(name.as_bytes());
    }
    if ech {
        exts.extend_from_slice(&[0xfe, 0x0d, 0, 2, 0xaa, 0xbb]);
    }
    let mut body = vec![0x03, 0x03];
    body.extend_from_slice(&[7u8; 32]);
    body.push(0); // session id
    body.extend_from_slice(&[0, 2, 0x13, 0x01]); // one cipher suite
    body.extend_from_slice(&[1, 0]); // compression
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);
    let mut hs = vec![0x01, 0, (body.len() >> 8) as u8, body.len() as u8];
    hs.extend_from_slice(&body);
    let mut rec = vec![0x16, 0x03, 0x01];
    rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    rec.extend_from_slice(&hs);
    rec
}

struct Tcp {
    seq: u32,
}

fn ipv4(src: [u8; 4], dst: [u8; 4], proto: u8, transport: &[u8]) -> Vec<u8> {
    let mut p = vec![0x45, 0, 0, 0, 0, 0, 0, 0, 64, proto, 0, 0];
    p.extend_from_slice(&src);
    p.extend_from_slice(&dst);
    let total = (20 + transport.len()) as u16;
    p[2..4].copy_from_slice(&total.to_be_bytes());
    p.extend_from_slice(transport);
    p
}

fn udp(sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
    let mut u = Vec::new();
    u.extend_from_slice(&sport.to_be_bytes());
    u.extend_from_slice(&dport.to_be_bytes());
    u.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    u.extend_from_slice(&[0, 0]);
    u.extend_from_slice(payload);
    u
}

fn tcp(sport: u16, dport: u16, t: &Tcp, payload: &[u8]) -> Vec<u8> {
    let mut s = Vec::new();
    s.extend_from_slice(&sport.to_be_bytes());
    s.extend_from_slice(&dport.to_be_bytes());
    s.extend_from_slice(&t.seq.to_be_bytes());
    s.extend_from_slice(&[0, 0, 0, 0, 0x50, 0x18, 0xff, 0xff, 0, 0, 0, 0]);
    s.extend_from_slice(payload);
    s
}

fn ethernet(ip: &[u8]) -> Vec<u8> {
    let mut f = vec![0u8; 12];
    f.extend_from_slice(&[0x08, 0x00]);
    f.extend_from_slice(ip);
    f
}

fn pcap(frames: &[Vec<u8>]) -> Vec<u8> {
    let mut out = vec![
        0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x40, 0x06, 0, 0, 1, 0, 0, 0,
    ];
    for f in frames {
        out.extend_from_slice(&[0; 8]);
        out.extend_from_slice(&(f.len() as u32).to_le_bytes());
        out.extend_from_slice(&(f.len() as u32).to_le_bytes());
        out.extend_from_slice(f);
    }
    out
}

fn pcapng(frames: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    // Section header
    out.extend_from_slice(&[0x0a, 0x0d, 0x0d, 0x0a]);
    out.extend_from_slice(&28u32.to_le_bytes());
    out.extend_from_slice(&[0x4d, 0x3c, 0x2b, 0x1a, 1, 0, 0, 0]);
    out.extend_from_slice(&u64::MAX.to_le_bytes());
    out.extend_from_slice(&28u32.to_le_bytes());
    // Interface description: Ethernet
    out.extend_from_slice(&1u32.to_le_bytes());
    out.extend_from_slice(&20u32.to_le_bytes());
    out.extend_from_slice(&[1, 0, 0, 0, 0xff, 0xff, 0, 0]);
    out.extend_from_slice(&20u32.to_le_bytes());
    for f in frames {
        let padded = f.len().div_ceil(4) * 4;
        let total = (32 + padded) as u32;
        out.extend_from_slice(&6u32.to_le_bytes());
        out.extend_from_slice(&total.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&[0; 8]);
        out.extend_from_slice(&(f.len() as u32).to_le_bytes());
        out.extend_from_slice(&(f.len() as u32).to_le_bytes());
        out.extend_from_slice(f);
        out.extend(std::iter::repeat_n(0u8, padded - f.len()));
        out.extend_from_slice(&total.to_le_bytes());
    }
    out
}

const ME: [u8; 4] = [192, 168, 1, 20];
const ROUTER: [u8; 4] = [192, 168, 1, 1];
const ISP_DNS: [u8; 4] = [81, 20, 30, 40];
const CLOUDFLARE: [u8; 4] = [1, 1, 1, 1];
const SERVER: [u8; 4] = [151, 101, 1, 69];

fn query_frame(to: [u8; 4], name: &str) -> Vec<u8> {
    ethernet(&ipv4(ME, to, 17, &udp(50000, 53, &dns_query(name))))
}

fn hello_frame(sni: Option<&str>, ech: bool) -> Vec<u8> {
    ethernet(&ipv4(
        ME,
        SERVER,
        6,
        &tcp(51000, 443, &Tcp { seq: 1000 }, &client_hello(sni, ech, 0)),
    ))
}

// ---------- Protocol parsing ----------

#[test]
fn parses_dns_query_and_response() {
    let q = protocols::parse_dns(&dns_query("Example.COM")).unwrap();
    assert!(!q.is_response);
    assert_eq!(q.name, "example.com");
    assert_eq!(q.qtype, 1);

    let r = protocols::parse_dns(&dns_response("example.com", [93, 184, 216, 34])).unwrap();
    assert!(r.is_response);
    assert_eq!(
        r.addresses,
        vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))]
    );
}

#[test]
fn dns_parser_rejects_garbage_and_pointer_loops() {
    assert!(protocols::parse_dns(&[1, 2, 3]).is_none());
    let mut looped = vec![0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    looped.extend_from_slice(&[0xc0, 12]); // points at itself
    looped.extend_from_slice(&[0, 1, 0, 1]);
    assert!(protocols::parse_dns(&looped).is_none());
}

#[test]
fn parses_sni_ech_and_missing_sni() {
    let h = protocols::parse_client_hello(&client_hello(Some("Example.org"), false, 0)).unwrap();
    assert_eq!(h.sni.as_deref(), Some("example.org"));
    assert!(!h.ech && h.complete);

    let h =
        protocols::parse_client_hello(&client_hello(Some("cloudflare-ech.com"), true, 0)).unwrap();
    assert!(h.ech);

    let h = protocols::parse_client_hello(&client_hello(None, false, 0)).unwrap();
    assert_eq!(h.sni, None);
    assert!(h.complete);

    assert!(protocols::parse_client_hello(b"GET / HTTP/1.1\r\n").is_none());
}

#[test]
fn truncated_hello_is_incomplete_not_complete() {
    let full = client_hello(Some("late.example"), false, 1400);
    let cut = &full[..600];
    let h = protocols::parse_client_hello(cut).unwrap();
    assert_eq!(h.sni, None);
    assert!(!h.complete);
}

// ---------- Capture files ----------

#[test]
fn reads_pcap_and_pcapng_the_same() {
    let frames = vec![
        query_frame(ISP_DNS, "a.example"),
        hello_frame(Some("b.example"), false),
    ];
    for bytes in [pcap(&frames), pcapng(&frames)] {
        let agg = analyze(&bytes).unwrap();
        assert_eq!(agg.total_packets, 2);
        assert_eq!(agg.dns.get("a.example"), Some(&1));
        assert!(agg.tls.contains_key("b.example"));
    }
}

#[test]
fn rejects_non_capture_files_and_tolerates_truncation() {
    assert!(analyze(b"not a capture").is_err());
    assert!(analyze(&[]).is_err());
    let mut bytes = pcap(&[
        query_frame(ISP_DNS, "a.example"),
        query_frame(ISP_DNS, "b.example"),
    ]);
    bytes.truncate(bytes.len() - 5); // cut the last record
    assert_eq!(analyze(&bytes).unwrap().total_packets, 1);
}

// ---------- Analysis ----------

#[test]
fn stitches_a_hello_split_across_segments() {
    let hello = client_hello(Some("split.example"), false, 1400);
    let (a, b) = hello.split_at(900);
    let frames = vec![
        ethernet(&ipv4(
            ME,
            SERVER,
            6,
            &tcp(51000, 443, &Tcp { seq: 5000 }, a),
        )),
        ethernet(&ipv4(
            ME,
            SERVER,
            6,
            &tcp(51000, 443, &Tcp { seq: 5000 + 900 }, b),
        )),
    ];
    let agg = analyze(&pcap(&frames)).unwrap();
    assert!(agg.tls.contains_key("split.example"));
    assert_eq!(agg.tls["split.example"].0, 1);
}

#[test]
fn ignores_application_data_and_lan_traffic() {
    let data = ethernet(&ipv4(
        ME,
        SERVER,
        6,
        &tcp(
            51000,
            443,
            &Tcp { seq: 1 },
            &[0x17, 0x03, 0x03, 0, 5, 1, 2, 3, 4, 5],
        ),
    ));
    let lan = ethernet(&ipv4(
        ME,
        ROUTER,
        17,
        &udp(50000, 53, &dns_query("router.lan")),
    ));
    let agg = analyze(&pcap(&[data, lan])).unwrap();
    assert!(agg.tls.is_empty());
    // The router lookup is still a DNS query the device made, but its bytes aren't counted toward public destinations.
    assert_eq!(agg.plaintext_dns, 1);
    assert!(agg.dest.len() == 1);
}

#[test]
fn names_destinations_from_dns_answers_and_counts_quic() {
    let answer = ethernet(&ipv4(
        ISP_DNS,
        ME,
        17,
        &udp(53, 50000, &dns_response("video.example", SERVER)),
    ));
    let quic = ethernet(&ipv4(ME, SERVER, 17, &udp(52000, 443, &[0xc0; 50])));
    let agg = analyze(&pcap(&[answer, quic])).unwrap();
    let report = build_report(&agg, "macos", Some("en0".into()), 30);
    assert_eq!(report.quic_packets, 1);
    let dest = report
        .destinations
        .iter()
        .find(|d| d.address == "151.101.1.69")
        .unwrap();
    assert_eq!(dest.name.as_deref(), Some("video.example"));
    assert!(dest.quic);
    assert!(report.findings.iter().any(|f| f.title.contains("QUIC")));
}

// ---------- Report and findings ----------

fn titles(r: &PrivacyReport) -> Vec<String> {
    r.findings.iter().map(|f| f.title.clone()).collect()
}

#[test]
fn plaintext_dns_to_isp_is_the_top_finding() {
    let frames = vec![
        query_frame(ISP_DNS, "news.example"),
        query_frame(ISP_DNS, "news.example"),
        query_frame(ISP_DNS, "mail.example"),
        hello_frame(Some("news.example"), false),
    ];
    let report = build_report(&analyze(&pcap(&frames)).unwrap(), "windows", None, 30);
    assert_eq!(report.plaintext_dns_queries, 3);
    assert_eq!(report.visible_domains, 2); // news.example appears in both DNS and TLS
    assert_eq!(
        report.dns_queries[0],
        DnsName {
            name: "news.example".into(),
            count: 2,
            category: None
        }
    );
    assert_eq!(report.resolvers[0].kind, "other");
    assert_eq!(report.findings[0].level, Level::High);
    assert!(report.findings[0]
        .remediation
        .as_deref()
        .unwrap()
        .contains("Settings"));
    assert!(titles(&report)
        .iter()
        .any(|t| t.contains("site names are readable")));
}

#[test]
fn encrypted_dns_without_plaintext_is_good_but_sni_remains() {
    let frames = vec![
        ethernet(&ipv4(
            ME,
            CLOUDFLARE,
            6,
            &tcp(
                51001,
                443,
                &Tcp { seq: 1 },
                &client_hello(Some("cloudflare-dns.com"), false, 0),
            ),
        )),
        hello_frame(Some("site.example"), false),
    ];
    let report = build_report(
        &analyze(&pcap(&frames)).unwrap(),
        "macos",
        Some("en0".into()),
        30,
    );
    assert_eq!(report.plaintext_dns_queries, 0);
    assert_eq!(
        report.encrypted_dns_providers,
        vec!["Cloudflare".to_string()]
    );
    assert!(report
        .findings
        .iter()
        .any(|f| f.level == Level::Good && f.title.contains("Encrypted DNS")));
    assert!(!report.findings.iter().any(|f| f.level == Level::High));
}

#[test]
fn router_resolver_is_explained_and_known_resolver_labelled() {
    let frames = vec![
        query_frame(ROUTER, "a.example"),
        query_frame(CLOUDFLARE, "b.example"),
    ];
    let report = build_report(&analyze(&pcap(&frames)).unwrap(), "macos", None, 30);
    let kinds: Vec<_> = report
        .resolvers
        .iter()
        .map(|r| (r.address.as_str(), r.kind))
        .collect();
    assert!(kinds.contains(&("192.168.1.1", "local")));
    assert!(kinds.contains(&("1.1.1.1", "public")));
    assert!(titles(&report)
        .iter()
        .any(|t| t.contains("through your router")));
}

#[test]
fn ech_names_are_marked_and_not_counted_as_exposed() {
    let report = build_report(
        &analyze(&pcap(&[hello_frame(Some("cloudflare-ech.com"), true)])).unwrap(),
        "macos",
        None,
        30,
    );
    assert!(report.tls_names[0].ech);
    assert!(!titles(&report).iter().any(|t| t.contains("readable")));
    assert!(titles(&report).iter().any(|t| t.contains("ECH")));
}

#[test]
fn empty_capture_says_so() {
    let report = build_report(&Aggregate::default(), "macos", None, 30);
    assert_eq!(report.findings.len(), 1);
    assert!(report.findings[0].title.contains("No traffic"));
}

// ---------- Platform backends ----------

#[test]
fn parses_default_route_interface() {
    let out = "   route to: default\ndestination: default\n       mask: default\n    gateway: 192.168.1.1\n  interface: en0\n      flags: <UP,GATEWAY,DONE,STATIC>\n";
    assert_eq!(mac::parse_default_interface(out).as_deref(), Some("en0"));
    assert_eq!(mac::parse_default_interface("no route"), None);
}

#[test]
fn osascript_embeds_only_validated_values() {
    let one = |iface: &str, path: &str| vec![(iface.to_string(), std::path::PathBuf::from(path))];
    let ok = mac::build_osascript(
        &one(
            "en0",
            "/var/folders/ab/T/desktop-analyser-capture-1/capture.pcap",
        ),
        30,
    )
    .unwrap();
    assert!(ok.contains("-G 30 -W 1"));
    assert!(ok.contains("port 53 or port 853 or port 443"));
    assert!(ok.contains("with administrator privileges"));
    assert!(!ok.contains("virtual machines"));
    assert!(mac::build_osascript(&one("en0; rm -rf ~", "/tmp/x/capture.pcap"), 30).is_err());
    assert!(mac::build_osascript(&one("en0", "/tmp/it's/capture.pcap"), 30).is_err());
    assert!(mac::build_osascript(&one("en0", "/tmp/a\"b/capture.pcap"), 30).is_err());
    assert!(mac::build_osascript(&[], 30).is_err());
}

#[test]
fn osascript_records_vm_bridges_in_parallel() {
    let targets = vec![
        (
            "en0".to_string(),
            std::path::PathBuf::from("/tmp/c/capture.pcap"),
        ),
        (
            "bridge100".to_string(),
            std::path::PathBuf::from("/tmp/c/vm-bridge100.pcap"),
        ),
    ];
    let script = mac::build_osascript(&targets, 20).unwrap();
    assert!(script.contains("-i en0 ") && script.contains("-i bridge100 "));
    assert!(
        script.contains("& /usr/sbin/tcpdump"),
        "both run at once: {script}"
    );
    assert!(
        script.contains("wait; /bin/chmod 644 '/tmp/c/capture.pcap' '/tmp/c/vm-bridge100.pcap'"),
        "{script}"
    );
    assert!(script.contains("your connection and your virtual machines reveal for 20 seconds"));
    let bad = vec![
        targets[0].clone(),
        (
            "bridge100 -w /etc/x".to_string(),
            std::path::PathBuf::from("/tmp/c/x.pcap"),
        ),
    ];
    assert!(mac::build_osascript(&bad, 20).is_err());
}

#[test]
fn powershell_script_quotes_the_folder_and_filters_ports() {
    assert_eq!(
        windows::ps_quote(r"C:\Users\O'Brien\Temp"),
        r"'C:\Users\O''Brien\Temp'"
    );
    assert_eq!(windows::ps_quote("a\u{2019}b"), "'a\u{2019}\u{2019}b'");
    let script =
        windows::build_capture_script(Path::new(r"C:\Users\O'Brien\AppData\Local\Temp\cap"), 30)
            .unwrap();
    assert!(script.contains(r"$dir = 'C:\Users\O''Brien\AppData\Local\Temp\cap'"));
    for port in ["53", "853", "443"] {
        assert!(script.contains(&format!("pktmon filter add -p {port}")));
    }
    assert!(script.contains("Start-Sleep -Seconds 30"));
    assert!(script.contains("etl2pcap"));
}

#[test]
fn identifies_tunnel_interfaces() {
    assert!(is_tunnel_interface("utun4"));
    assert!(!is_tunnel_interface("en0"));
}

#[test]
fn reads_linux_default_route_interface() {
    let table =
        "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n\
        docker0\t000011AC\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0\n\
        wlp3s0\t00000000\t0101A8C0\t0003\t0\t0\t600\t00000000\t0\t0\t0\n\
        enp0s31f6\t00000000\t0101A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n";
    assert_eq!(
        linux::parse_default_interface(table).as_deref(),
        Some("enp0s31f6")
    );
    assert_eq!(linux::parse_default_interface("Iface\tDestination\n"), None);
}

#[test]
fn linux_capture_arguments_are_validated() {
    let file = Path::new("/tmp/desktop-analyser-capture-1/capture.pcap");
    let args = linux::build_args(
        "/usr/bin/timeout",
        "/usr/sbin/tcpdump",
        Some("wlp3s0"),
        file,
        30,
    )
    .unwrap();
    assert_eq!(
        args[..5],
        ["/usr/bin/timeout", "-s", "INT", "30", "/usr/sbin/tcpdump"]
    );
    assert!(args.windows(2).any(|w| w == ["-i", "wlp3s0"]));
    assert!(args
        .windows(2)
        .any(|w| w == ["-w", "/tmp/desktop-analyser-capture-1/capture.pcap"]));
    assert_eq!(args.last().unwrap(), "port 53 or port 853 or port 443");

    let any = linux::build_args("/usr/bin/timeout", "/usr/sbin/tcpdump", None, file, 30).unwrap();
    assert!(any.windows(2).any(|w| w == ["-i", "any"]));

    assert!(linux::build_args("t", "d", Some("eth0; rm -rf ~"), file, 30).is_err());
    assert!(linux::build_args(
        "t",
        "d",
        Some("eth0"),
        Path::new("/tmp/it's/capture.pcap"),
        30
    )
    .is_err());
    assert!(linux::build_args(
        "t",
        "d",
        Some("eth0"),
        Path::new("relative/capture.pcap"),
        30
    )
    .is_err());
}

#[test]
fn linux_pkexec_refusal_is_explained() {
    assert!(linux::explain_failure(126, "").contains("declined"));
    assert!(
        linux::explain_failure(127, "Error executing command as another user").contains("declined")
    );
    assert!(linux::explain_failure(1, "tcpdump: eth9: No such device").contains("No such device"));
}

// ---------- Virtual machines and adult sites ----------

const VM: [u8; 4] = [192, 168, 64, 3];
const VM2: [u8; 4] = [192, 168, 64, 5];
const BRIDGE: [u8; 4] = [192, 168, 64, 1];

fn vm_query(from: [u8; 4], name: &str) -> Vec<u8> {
    ethernet(&ipv4(from, BRIDGE, 17, &udp(50000, 53, &dns_query(name))))
}

fn vm_hello(from: [u8; 4], port: u16, sni: &str) -> Vec<u8> {
    ethernet(&ipv4(
        from,
        SERVER,
        6,
        &tcp(
            port,
            443,
            &Tcp { seq: 1 },
            &client_hello(Some(sni), false, 0),
        ),
    ))
}

#[test]
fn bridge_capture_is_split_by_vm() {
    let frames = vec![
        vm_query(VM, "www.pornhub.com"),
        vm_hello(VM, 50100, "www.pornhub.com"),
        vm_hello(VM, 50101, "news.example"),
        vm_query(VM2, "docs.example"),
        // The bridge's own chatter belongs to no VM.
        ethernet(&ipv4(
            BRIDGE,
            [224, 0, 0, 251],
            17,
            &udp(5353, 5353, &dns_query("x.local")),
        )),
    ];
    let names = HashMap::from([(IpAddr::from(VM), "Windows".to_string())]);
    let vms = vm_activities(&pcap(&frames), &names).unwrap();
    assert_eq!(vms.len(), 2);
    let windows = vms.iter().find(|v| v.name == "Windows").unwrap();
    assert_eq!(windows.address, "192.168.64.3");
    assert_eq!(windows.adult_domains, vec!["www.pornhub.com".to_string()]);
    assert_eq!(
        windows.domains[0],
        DnsName {
            name: "www.pornhub.com".into(),
            count: 2,
            category: Some("adult")
        }
    );
    assert_eq!(windows.destinations[0].address, "151.101.1.69");
    let other = vms.iter().find(|v| v.address == "192.168.64.5").unwrap();
    assert_eq!(other.name, "Virtual machine 192.168.64.5");
    assert!(other.adult_domains.is_empty());
}

#[test]
fn adult_sites_are_flagged_and_attributed() {
    // This computer's capture sees the VM's lookups too, after NAT, plus one of its own.
    let frames = vec![
        query_frame(ISP_DNS, "www.pornhub.com"),
        query_frame(ISP_DNS, "xvideos.com"),
        hello_frame(Some("site.example"), false),
    ];
    let mut report = build_report(
        &analyze(&pcap(&frames)).unwrap(),
        "macos",
        Some("en0".into()),
        30,
    );
    assert_eq!(
        report.adult_domains,
        vec!["www.pornhub.com".to_string(), "xvideos.com".to_string()]
    );
    assert!(report
        .dns_queries
        .iter()
        .any(|d| d.name == "xvideos.com" && d.category == Some("adult")));
    assert!(report.tls_names.iter().all(|t| t.category.is_none()));
    assert!(
        titles(&report).contains(&"2 adult sites were contacted from this computer".to_string())
    );

    let vm_frames = vec![vm_query(VM, "www.pornhub.com")];
    let names = HashMap::from([(IpAddr::from(VM), "Windows".to_string())]);
    report.virtual_machines = vm_activities(&pcap(&vm_frames), &names).unwrap();
    report.findings = findings(&report);
    let t = titles(&report);
    assert!(
        t.contains(&"Adult sites were visited in the virtual machine \"Windows\"".to_string()),
        "{t:?}"
    );
    // pornhub is attributed to the VM; only xvideos is left for this computer.
    assert!(
        t.contains(&"1 adult site was contacted from this computer".to_string()),
        "{t:?}"
    );
}

#[test]
fn no_adult_finding_for_ordinary_sites() {
    let report = build_report(
        &analyze(&pcap(&[query_frame(ISP_DNS, "news.example")])).unwrap(),
        "macos",
        None,
        30,
    );
    assert!(report.adult_domains.is_empty());
    assert!(!titles(&report).iter().any(|t| t.contains("dult")));
}

#[test]
fn adult_site_reached_only_over_quic_is_flagged() {
    // Encrypted DNS and HTTP/3: the only clue is the QUIC Initial's ClientHello.
    use super::quic::tests::{client_hello as quic_hello, crypto, protect};
    let dcid = [9u8, 8, 7, 6, 5, 4, 3, 2];
    let initial = protect(1, &dcid, 0, &crypto(0, &quic_hello("www.xvideos.com", 200)));
    let frames = vec![ethernet(&ipv4(ME, SERVER, 17, &udp(52000, 443, &initial)))];
    let report = build_report(
        &analyze(&pcap(&frames)).unwrap(),
        "macos",
        Some("en0".into()),
        30,
    );
    assert!(report
        .tls_names
        .iter()
        .any(|t| t.name == "www.xvideos.com" && t.category == Some("adult")));
    assert_eq!(report.adult_domains, vec!["www.xvideos.com".to_string()]);
    assert_eq!(
        report
            .destinations
            .iter()
            .find(|d| d.address == "151.101.1.69")
            .unwrap()
            .name
            .as_deref(),
        Some("www.xvideos.com")
    );
}

#[test]
fn live_learner_reads_names_from_a_growing_capture() {
    use super::live::NameLearner;
    use super::quic::tests::{client_hello as quic_hello, crypto, protect};
    const OTHER: [u8; 4] = [104, 16, 0, 1];
    let initial = protect(
        1,
        &[1, 2, 3, 4, 5, 6, 7, 8],
        0,
        &crypto(0, &quic_hello("cdn.xnxx.com", 64)),
    );
    let file = pcap(&[
        ethernet(&ipv4(
            ISP_DNS,
            ME,
            17,
            &udp(53, 50000, &dns_response("video.example", SERVER)),
        )),
        hello_frame(Some("news.example"), false),
        ethernet(&ipv4(ME, OTHER, 17, &udp(52000, 443, &initial))),
    ]);
    // Arrives in uneven chunks, cutting records in half, as tcpdump -U writes it.
    let mut learner = NameLearner::default();
    let mut names = Vec::new();
    for chunk in file.chunks(37) {
        names.extend(learner.feed(chunk).unwrap());
    }
    let pairs: Vec<(String, String)> = names
        .into_iter()
        .map(|(n, ip)| (n, ip.to_string()))
        .collect();
    assert_eq!(
        pairs,
        vec![
            ("video.example".to_string(), "151.101.1.69".to_string()),
            ("news.example".to_string(), "151.101.1.69".to_string()),
            ("cdn.xnxx.com".to_string(), "104.16.0.1".to_string()),
        ]
    );
    assert!(learner.feed(b"").unwrap().is_empty());
    assert!(
        NameLearner::default().feed(&[0u8; 30]).is_err(),
        "not a pcap file"
    );
}
