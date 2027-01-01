use super::network::parse_nettop;
use super::provenance::{decode_hex, parse_quarantine_agent, parse_where_froms};
use super::security::*;
use super::startup::{parse_print_disabled, read_launch_plist, valid_label};
use super::*;
use crate::security::CheckStatus;
use std::net::IpAddr;

#[test]
fn dates_round_trip() {
    assert_eq!(days_from_iso("1970-01-01T00:00:00Z"), Some(0));
    assert_eq!(days_from_iso("2026-11-20"), Some(20_777));
    assert_eq!(
        days_from_iso("2024-02-29T12:00:00Z").map(|d| d - days_from_iso("2024-02-28").unwrap()),
        Some(1)
    );
    assert_eq!(days_from_iso("garbage"), None);
    let t = UNIX_EPOCH + Duration::from_secs(20_777 * 86_400 + 3_723);
    assert_eq!(iso_utc(t).as_deref(), Some("2026-11-20T01:02:03Z"));
}

#[test]
fn reads_codesign_output() {
    let developer = "Executable=/Applications/X.app/Contents/MacOS/X\nIdentifier=com.google.Chrome\nAuthority=Developer ID Application: Google LLC (EQHXZ8M8AV)\nAuthority=Developer ID Certification Authority\nTeamIdentifier=EQHXZ8M8AV\n";
    assert_eq!(
        parse_codesign_details(developer),
        ("Valid", Some("Google LLC (EQHXZ8M8AV)".into()))
    );
    let apple = "Identifier=com.apple.mDNSResponder\nAuthority=Software Signing\nAuthority=Apple Code Signing Certification Authority\n";
    assert_eq!(
        parse_codesign_details(apple),
        ("Valid", Some("Apple".into()))
    );
    assert_eq!(
        parse_codesign_details("Identifier=cargo\nSignature=adhoc\nTeamIdentifier=not set\n"),
        ("AdHoc", None)
    );
    assert_eq!(
        parse_codesign_details("/tmp/x: code object is not signed at all\n"),
        ("NotSigned", None)
    );
}

#[test]
fn finds_the_enclosing_app() {
    let exe = Path::new(
        "/Applications/Google Chrome.app/Contents/Frameworks/Helper.app/Contents/MacOS/Helper",
    );
    assert_eq!(
        enclosing_app(exe),
        Some(Path::new("/Applications/Google Chrome.app"))
    );
    assert_eq!(enclosing_app(Path::new("/usr/local/bin/tool")), None);
}

#[test]
fn parses_nettop_sample() {
    let text = ",state,\n\
        launchd.1,,\n\
        tcp4 127.0.0.1:8021<->*:*,Listen,\n\
        udp4 *:67<->*:*,,\n\
        Google Chrome He.8425,,\n\
        tcp6 2a02:8108:5b00:e500::1.55867<->2a01:4f9:c012:7c29::1.443,Established,\n\
        udp4 192.168.1.2:50000<->142.250.1.1:443,,\n\
        udp4 *:*<->*:*,,\n\
        mDNSResponder.470,,\n\
        udp6 fe80::1%en0.5353<->*.*,,\n";
    let sockets = parse_nettop(text);
    assert_eq!(sockets.len(), 5);

    assert_eq!(
        (sockets[0].pid, sockets[0].protocol, sockets[0].local_port),
        (1, "TCP", 8021)
    );
    assert_eq!(sockets[0].state, "LISTENING");
    assert!(sockets[0].remote.is_none());

    assert!(sockets[1].local_ip.is_unspecified() && sockets[1].remote.is_none());

    let chrome = &sockets[2];
    assert_eq!(chrome.pid, 8425);
    assert_eq!(
        chrome.remote,
        Some(("2a01:4f9:c012:7c29::1".parse::<IpAddr>().unwrap(), 443))
    );
    assert_eq!(chrome.state, "ESTABLISHED");

    assert_eq!(
        sockets[3].remote,
        Some(("142.250.1.1".parse().unwrap(), 443))
    );
    assert_eq!((sockets[4].pid, sockets[4].local_port), (470, 5353));
}

#[test]
fn reads_security_tool_output() {
    assert_eq!(parse_filevault("FileVault is On.\n").as_deref(), Some("On"));
    assert_eq!(
        parse_filevault("FileVault is Off.\n").as_deref(),
        Some("Off")
    );
    assert_eq!(
        parse_filevault("FileVault is On.\nEncryption in progress: Percent completed = 40\n")
            .as_deref(),
        Some("Encrypting")
    );
    assert_eq!(
        parse_firewall("Firewall is enabled. (State = 1)"),
        Some(true)
    );
    assert_eq!(
        parse_firewall("Firewall is disabled. (State = 0)"),
        Some(false)
    );
    assert_eq!(parse_on_off("Firewall stealth mode is on"), Some(true));
    assert_eq!(parse_on_off("Firewall stealth mode is off"), Some(false));
    assert_eq!(parse_gatekeeper("assessments enabled\n"), Some(true));
    assert_eq!(parse_gatekeeper("assessments disabled\n"), Some(false));
    assert_eq!(
        parse_sip("System Integrity Protection status: enabled.\n").as_deref(),
        Some("enabled")
    );
    assert_eq!(
        parse_sip("System Integrity Protection status: unknown (Custom Configuration).\n")
            .as_deref(),
        Some("unknown (Custom Configuration)")
    );
    assert_eq!(
        parse_screen_lock(
            "2026-11-20 01:15:56.083 sysadminctl[1:2] screenLock delay is 300 seconds"
        ),
        Some(Some(300))
    );
    assert_eq!(
        parse_screen_lock("... screenLock delay is immediate"),
        Some(Some(0))
    );
    assert_eq!(parse_screen_lock("... screenLock is off"), Some(None));
    assert_eq!(parse_screen_lock("unexpected"), None);
}

#[test]
fn picks_os_and_xprotect_updates_from_install_history() {
    let json = r#"{"SPInstallHistoryDataType":[
        {"_name":"macOS 26.6.2","install_date":"2026-08-26T02:59:59Z","package_source":"package_source_apple"},
        {"_name":"macOS Sonoma","install_date":"2026-09-30T00:35:29Z","package_source":"package_source_apple"},
        {"_name":"Command Line Tools for Xcode 27.0","install_date":"2026-09-22T22:57:53Z","package_source":"package_source_apple"},
        {"_name":"XProtectPlistConfigData","install_date":"2026-11-11T22:33:42Z","package_source":"package_source_apple"},
        {"_name":"XProtect Fake","install_date":"2026-11-19T00:00:00Z","package_source":"package_source_other"}
    ]}"#;
    let items = parse_install_history(json);
    assert_eq!(items.len(), 5);
    let os: Vec<_> = items
        .iter()
        .filter(|i| is_os_update(i))
        .map(|i| i.name.as_str())
        .collect();
    assert_eq!(os, ["macOS 26.6.2"]);
    let xp: Vec<_> = items
        .iter()
        .filter(|i| is_xprotect(i))
        .map(|i| i.name.as_str())
        .collect();
    assert_eq!(xp, ["XProtectPlistConfigData"]);
    assert!(parse_install_history("not json").is_empty());
}

fn healthy() -> RawMacPosture {
    RawMacPosture {
        os_name: Some("macOS 26.6.2".into()),
        os_build: Some("25G83".into()),
        is_admin: true,
        filevault: Some("On".into()),
        firewall_enabled: Some(true),
        stealth_mode: Some(true),
        gatekeeper_enabled: Some(true),
        sip: Some("enabled".into()),
        days_since_xprotect_update: Some(8),
        days_since_os_update: Some(20),
        auto_security_updates: Some(true),
        remote_login: Some(false),
        screen_sharing: Some(false),
        auto_login_user: None,
        guest_enabled: Some(false),
        screen_lock_delay: Some(Some(0)),
    }
}

#[test]
fn healthy_mac_scores_100() {
    let report = evaluate(&healthy());
    assert!(report.supported);
    assert_eq!(report.score, Some(100));
    assert!(
        report
            .checks
            .iter()
            .all(|c| c.status == CheckStatus::Pass && c.remediation.is_none()),
        "{:#?}",
        report.checks
    );
}

#[test]
fn risky_mac_is_graded_down() {
    let raw = RawMacPosture {
        filevault: Some("Off".into()),
        gatekeeper_enabled: Some(false),
        sip: Some("disabled".into()),
        remote_login: Some(true),
        auto_login_user: Some("me".into()),
        screen_lock_delay: Some(None),
        ..healthy()
    };
    let report = evaluate(&raw);
    let status = |id: &str| report.checks.iter().find(|c| c.id == id).unwrap().status;
    assert_eq!(status("filevault"), CheckStatus::Fail);
    assert_eq!(status("gatekeeper"), CheckStatus::Fail);
    assert_eq!(status("sip"), CheckStatus::Fail);
    assert_eq!(status("remote-login"), CheckStatus::Warn);
    assert_eq!(status("auto-login"), CheckStatus::Fail);
    assert_eq!(status("screen-lock"), CheckStatus::Fail);
    assert!(report.score.unwrap() < 60);
    assert!(report
        .checks
        .iter()
        .filter(|c| c.status != CheckStatus::Pass)
        .all(|c| c.remediation.is_some()));
}

#[test]
fn unreadable_facts_are_unknown_not_failures() {
    let report = evaluate(&RawMacPosture::default());
    let unknown = report
        .checks
        .iter()
        .filter(|c| c.status == CheckStatus::Unknown)
        .count();
    // Auto-login has no "unreadable" state: a missing key means it's off.
    assert_eq!(unknown, report.checks.len() - 1);
    assert_eq!(report.score, Some(100));
}

#[test]
fn reads_launchd_overrides_and_plists() {
    let text = "\tdisabled services = {\n\t\t\"com.docker.helper\" => enabled\n\t\t\"com.apple.Siri.agent\" => disabled\n\t\t\"sh.brew.postgresql@16\" => true\n\t}\n";
    let map = parse_print_disabled(text);
    assert_eq!(map.get("com.docker.helper"), Some(&false));
    assert_eq!(map.get("com.apple.Siri.agent"), Some(&true));
    assert_eq!(map.get("sh.brew.postgresql@16"), Some(&true));

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("com.example.agent.plist");
    std::fs::write(
        &path,
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>com.example.agent</string>
  <key>ProgramArguments</key><array><string>/Applications/Example App.app/Contents/MacOS/agent</string><string>--background</string></array>
  <key>RunAtLoad</key><true/>
  <key>Disabled</key><true/>
</dict></plist>"#,
    )
    .unwrap();
    let item = read_launch_plist(&path).unwrap();
    assert_eq!(item.label, "com.example.agent");
    assert_eq!(
        item.command,
        "\"/Applications/Example App.app/Contents/MacOS/agent\" --background"
    );
    assert!(item.disabled_in_plist);
    assert!(crate::threat::command_references(
        &item.command,
        "/Applications/Example App.app/Contents/MacOS/agent"
    ));
}

#[test]
fn launchd_labels_are_validated() {
    assert!(valid_label("sh.brew.postgresql@16"));
    assert!(valid_label("us.zoom.updater.gui.501"));
    assert!(!valid_label("x'; rm -rf ~; '"));
    assert!(!valid_label("a b"));
    assert!(!valid_label(""));
}

#[test]
fn reads_download_provenance() {
    assert_eq!(
        parse_quarantine_agent("0083;6560f1a2;Google Chrome;8C7D0E2A-1111-2222-3333-444455556666")
            .as_deref(),
        Some("Google Chrome")
    );
    assert_eq!(parse_quarantine_agent("0081;6560f1a2;;"), None);
    assert_eq!(decode_hex("48 65\n6c6C 6f"), Some(b"Hello".to_vec()));
    assert_eq!(decode_hex("abc"), None);

    let mut bytes = Vec::new();
    plist::Value::Array(vec![
        "https://dl.example.com/x.dmg?token=1".into(),
        "https://example.com/download".into(),
    ])
    .to_writer_binary(&mut bytes)
    .unwrap();
    assert_eq!(
        parse_where_froms(&bytes),
        Some(vec![
            "https://dl.example.com/x.dmg?token=1".to_string(),
            "https://example.com/download".to_string()
        ])
    );
    assert_eq!(parse_where_froms(b"junk"), None);
}

/// Runs the real probes; only meaningful (and only run) on a Mac.
#[test]
fn live_probes_work_on_this_mac() {
    if std::env::consts::OS != "macos" {
        return;
    }
    let report = security::run_checks();
    assert!(
        report
            .os_name
            .as_deref()
            .is_some_and(|n| n.starts_with("macOS")),
        "{report:?}"
    );
    let known = report
        .checks
        .iter()
        .filter(|c| c.status != CheckStatus::Unknown)
        .count();
    assert!(
        known >= 8,
        "only {known} checks could be read: {:#?}",
        report.checks
    );

    let sockets = network::read_sockets().unwrap();
    assert!(!sockets.is_empty());

    let startup = startup::list().unwrap();
    assert!(startup.supported);

    let own = std::env::current_exe().unwrap();
    let facts = provenance::file_facts(&own);
    assert!(facts.exists && facts.sha256.as_ref().is_some_and(|h| h.len() == 64));
    assert!(facts.signature_status.is_some());
}

#[test]
fn only_real_modifications_count_as_tampering() {
    assert!(indicates_tampering(
        "/x/App: invalid signature (code or signature have been modified)"
    ));
    assert!(indicates_tampering("/x/App.app: a sealed resource is missing or invalid\nfile modified: /x/App.app/Contents/Resources/a"));
    assert!(!indicates_tampering(
        "/x/App: resource fork, Finder information, or similar detritus not allowed"
    ));
    assert!(!indicates_tampering(
        "/x/App: resource envelope is obsolete (custom omit rules)"
    ));
}
