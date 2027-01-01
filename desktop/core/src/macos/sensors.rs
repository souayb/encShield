//! macOS camera / microphone / screen recording / location activity and permissions.
//! See `crate::sensors` for what's shown and why.

use serde::Deserialize;
use std::collections::{BTreeSet, HashMap};
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use super::{days_from_iso, run};
use crate::sensors::{SensorApp, SensorGrant, SensorReport, SensorSession};

/// How much history the first refresh reads. A week takes ~13 s; three days ~5 s.
const INITIAL_HOURS: u32 = 72;
const LOG_TIMEOUT: Duration = Duration::from_secs(90);
const PREDICATE: &str = r#"subsystem == "com.apple.controlcenter" AND category == "sensor-indicators" AND composedMessage CONTAINS "Active activity attributions changed to""#;

/// One "attributions changed" event: when, and the full set active from then on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Change {
    pub ms: u64,
    pub active: BTreeSet<String>,
}

#[derive(Default)]
pub struct Monitor {
    changes: Vec<Change>,
    /// `YYYY-MM-DD HH:MM:SS` (local) of the newest entry read, for the next `log show --start`.
    cursor: Option<String>,
    loaded_since_ms: u64,
    apps: HashMap<String, SensorApp>,
}

impl Monitor {
    pub fn report(&mut self, hours: u32) -> SensorReport {
        let error = self.refresh().err();
        let now = now_ms();
        let window_start = now.saturating_sub(u64::from(hours.max(1)) * 3_600_000);
        let mut sessions = sessions_from(&self.changes);
        let mut active: Vec<SensorSession> = sessions
            .iter()
            .filter(|s| s.end_ms.is_none())
            .cloned()
            .collect();
        sessions.retain(|s| s.end_ms.is_none_or(|end| end >= window_start));
        sessions.sort_by_key(|s| std::cmp::Reverse(s.start_ms));
        active.sort_by_key(|s| std::cmp::Reverse(s.start_ms));
        for s in sessions.iter_mut().chain(active.iter_mut()) {
            s.app = self.app(&s.app.bundle_id);
        }
        let (grants, grants_error) = match read_grants() {
            Ok(raw) => {
                let grants = raw
                    .into_iter()
                    .map(|(kind, id, access, changed)| SensorGrant {
                        kind,
                        app: self.app(&id),
                        access,
                        changed_ms: changed,
                    })
                    .collect();
                (Some(grants), None)
            }
            Err(e) => (None, Some(e)),
        };
        SensorReport {
            supported: true,
            available_kinds: None,
            active,
            sessions,
            history_since_ms: self.loaded_since_ms.max(window_start),
            grants,
            grants_error,
            error,
        }
    }

    fn refresh(&mut self) -> Result<(), String> {
        let args: Vec<String> = match &self.cursor {
            None => {
                self.loaded_since_ms =
                    now_ms().saturating_sub(u64::from(INITIAL_HOURS) * 3_600_000);
                vec!["show".into(), "--last".into(), format!("{INITIAL_HOURS}h")]
            }
            Some(cursor) => vec!["show".into(), "--start".into(), cursor.clone()],
        };
        let mut full: Vec<&str> = args.iter().map(String::as_str).collect();
        full.extend(["--style", "ndjson", "--predicate", PREDICATE]);
        let out = run("/usr/bin/log", &full, LOG_TIMEOUT)?;
        let parsed = parse_log(&out.stdout);
        for (stamp, change) in parsed {
            // `--start` is inclusive to the second: skip entries already seen.
            if self.changes.last().is_some_and(|last| change.ms <= last.ms) {
                continue;
            }
            self.cursor = Some(stamp);
            self.changes.push(change);
        }
        if self.cursor.is_none() {
            // Nothing logged in the initial window: continue from now.
            self.cursor = Some(local_stamp_now());
        }
        Ok(())
    }

    fn app(&mut self, bundle_id: &str) -> SensorApp {
        if let Some(app) = self.apps.get(bundle_id) {
            return app.clone();
        }
        let app = resolve_app(bundle_id);
        self.apps.insert(bundle_id.to_string(), app.clone());
        app
    }
}

#[derive(Deserialize)]
struct LogLine {
    timestamp: String,
    #[serde(rename = "eventMessage")]
    event_message: String,
}

/// `log show --style ndjson` lines → (local `YYYY-MM-DD HH:MM:SS`, change), oldest first.
pub fn parse_log(text: &str) -> Vec<(String, Change)> {
    text.lines()
        .filter_map(|line| serde_json::from_str::<LogLine>(line.trim()).ok())
        .filter_map(|l| {
            let list = &l.event_message[l.event_message.find('[')?..];
            let active: BTreeSet<String> = serde_json::from_str::<Vec<String>>(list)
                .ok()?
                .into_iter()
                .collect();
            Some((
                l.timestamp.get(..19)?.to_string(),
                Change {
                    ms: parse_timestamp(&l.timestamp)?,
                    active,
                },
            ))
        })
        .collect()
}

/// `2026-11-19 22:48:17.169354+0100` → Unix milliseconds.
pub fn parse_timestamp(text: &str) -> Option<u64> {
    let days = days_from_iso(text.get(..10)?)?;
    let h: i64 = text.get(11..13)?.parse().ok()?;
    let m: i64 = text.get(14..16)?.parse().ok()?;
    let s: i64 = text.get(17..19)?.parse().ok()?;
    let rest = text.get(19..)?;
    let (frac, offset) = match rest.find(['+', '-']) {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "+0000"),
    };
    let millis: i64 = frac
        .trim_start_matches('.')
        .get(..3)
        .and_then(|f| f.parse().ok())
        .unwrap_or(0);
    let sign = if offset.starts_with('-') { -1 } else { 1 };
    let oh: i64 = offset.get(1..3)?.parse().ok()?;
    let om: i64 = offset.get(3..5).and_then(|v| v.parse().ok()).unwrap_or(0);
    let local = ((days * 86_400 + h * 3600 + m * 60 + s) * 1000) + millis;
    let utc = local - sign * (oh * 3600 + om * 60) * 1000;
    u64::try_from(utc).ok()
}

/// Turns the sequence of "now active" sets into sessions: an entry starts when it appears and
/// ends when a later set no longer contains it. Entries still present at the end are ongoing.
pub fn sessions_from(changes: &[Change]) -> Vec<SensorSession> {
    let mut open: HashMap<String, u64> = HashMap::new();
    let mut done = Vec::new();
    for change in changes {
        let ended: Vec<String> = open
            .keys()
            .filter(|k| !change.active.contains(*k))
            .cloned()
            .collect();
        for key in ended {
            let start = open.remove(&key).unwrap_or(change.ms);
            if let Some(s) = session(&key, start, Some(change.ms)) {
                done.push(s);
            }
        }
        for key in &change.active {
            open.entry(key.clone()).or_insert(change.ms);
        }
    }
    done.extend(
        open.into_iter()
            .filter_map(|(key, start)| session(&key, start, None)),
    );
    done
}

fn session(key: &str, start_ms: u64, end_ms: Option<u64>) -> Option<SensorSession> {
    let (prefix, bundle_id) = key.split_once(':')?;
    let kind = match prefix {
        "cam" => "camera",
        "mic" => "microphone",
        "scr" => "screen",
        "loc" => "location",
        _ => return None,
    };
    Some(SensorSession {
        kind: kind.into(),
        app: placeholder(bundle_id),
        start_ms,
        end_ms,
    })
}

fn placeholder(bundle_id: &str) -> SensorApp {
    SensorApp {
        bundle_id: bundle_id.into(),
        name: bundle_id.into(),
        path: None,
        system: bundle_id.starts_with("com.apple."),
    }
}

/// Bundle ids from logs and the privacy database are passed to tools only after this check.
pub fn valid_bundle_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 255
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || ".-_".contains(c))
}

/// Finds the app for a bundle id with Spotlight and reads its display name.
fn resolve_app(bundle_id: &str) -> SensorApp {
    let mut app = placeholder(bundle_id);
    if bundle_id.starts_with('/') {
        // The privacy database names some command-line tools by path.
        app.name = Path::new(bundle_id)
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_default();
        app.path = Some(bundle_id.to_string());
        return app;
    }
    if !valid_bundle_id(bundle_id) {
        return app;
    }
    let query = format!("kMDItemCFBundleIdentifier == '{bundle_id}'");
    if let Ok(out) = run("/usr/bin/mdfind", &[&query], Duration::from_secs(10)) {
        if let Some(path) = out.stdout.lines().find(|l| l.ends_with(".app")) {
            app.path = Some(path.to_string());
            let plist = plist::Value::from_file(Path::new(path).join("Contents/Info.plist")).ok();
            let field = |k: &str| {
                plist
                    .as_ref()
                    .and_then(|p| p.as_dictionary())
                    .and_then(|d| d.get(k))
                    .and_then(|v| v.as_string())
                    .map(str::to_string)
            };
            app.name = field("CFBundleDisplayName")
                .or_else(|| field("CFBundleName"))
                .unwrap_or_else(|| {
                    Path::new(path)
                        .file_stem()
                        .map(|s| s.to_string_lossy().to_string())
                        .unwrap_or_default()
                });
            return app;
        }
    }
    // No app bundle (daemons, system services): the last part of the id reads best.
    app.name = friendly_name(bundle_id);
    app
}

/// `com.apple.systemuiserver` → `systemuiserver`; `com.google.Chrome.helper` → `Chrome.helper`.
pub fn friendly_name(bundle_id: &str) -> String {
    let parts: Vec<&str> = bundle_id.split('.').collect();
    if parts.len() > 2 {
        parts[2..].join(".")
    } else {
        bundle_id.to_string()
    }
}

type RawGrant = (String, String, String, Option<u64>);

/// Camera and microphone grants from the user's privacy database, screen recording from the
/// system one. Both need Full Disk Access.
fn read_grants() -> Result<Vec<RawGrant>, String> {
    let home = dirs::home_dir().ok_or("No home folder")?;
    let user_db = home.join("Library/Application Support/com.apple.TCC/TCC.db");
    let mut grants = query_tcc(&user_db, &["kTCCServiceCamera", "kTCCServiceMicrophone"])?;
    // The system database holds screen recording; it needs the same permission, so a failure
    // here after the user one worked is unexpected but not fatal.
    if let Ok(more) = query_tcc(
        Path::new("/Library/Application Support/com.apple.TCC/TCC.db"),
        &["kTCCServiceScreenCapture"],
    ) {
        grants.extend(more);
    }
    Ok(grants)
}

#[derive(Deserialize)]
struct TccRow {
    service: String,
    client: String,
    auth_value: i64,
    last_modified: Option<i64>,
}

fn query_tcc(db: &Path, services: &[&str]) -> Result<Vec<RawGrant>, String> {
    let list = services
        .iter()
        .map(|s| format!("'{s}'"))
        .collect::<Vec<_>>()
        .join(",");
    let sql = format!("SELECT service, client, auth_value, last_modified FROM access WHERE service IN ({list}) ORDER BY client");
    let db = db.to_str().ok_or("Bad database path")?;
    let out = run(
        "/usr/bin/sqlite3",
        &["-readonly", "-json", db, &sql],
        Duration::from_secs(10),
    )?;
    if out.code != 0 {
        let err = out.stderr.to_lowercase();
        return Err(
            if err.contains("authorization denied") || err.contains("unable to open") {
                "full-disk-access".into()
            } else {
                format!("Couldn't read the privacy database: {}", out.stderr.trim())
            },
        );
    }
    parse_tcc_json(&out.stdout)
}

/// `sqlite3 -json` rows → (kind, client, access, changed ms). An empty result prints nothing.
pub fn parse_tcc_json(text: &str) -> Result<Vec<RawGrant>, String> {
    if text.trim().is_empty() {
        return Ok(vec![]);
    }
    let rows: Vec<TccRow> = serde_json::from_str(text)
        .map_err(|e| format!("Couldn't read the privacy database: {e}"))?;
    Ok(rows
        .into_iter()
        .filter_map(|r| {
            let kind = match r.service.as_str() {
                "kTCCServiceCamera" => "camera",
                "kTCCServiceMicrophone" => "microphone",
                "kTCCServiceScreenCapture" => "screen",
                _ => return None,
            };
            let access = match r.auth_value {
                0 => "denied",
                2 => "allowed",
                3 => "limited",
                _ => return None,
            };
            Some((
                kind.into(),
                r.client,
                access.into(),
                r.last_modified
                    .and_then(|t| u64::try_from(t).ok())
                    .map(|t| t * 1000),
            ))
        })
        .collect())
}

/// `tccutil reset <Service> <bundle id>`: the app has to ask again next time.
pub fn reset_access(kind: &str, bundle_id: &str) -> Result<(), String> {
    let service = match kind {
        "camera" => "Camera",
        "microphone" => "Microphone",
        "screen" => "ScreenCapture",
        _ => return Err("Only camera, microphone and screen recording access can be reset".into()),
    };
    if !valid_bundle_id(bundle_id) {
        return Err("Unexpected app identifier".into());
    }
    let out = run(
        "/usr/bin/tccutil",
        &["reset", service, bundle_id],
        Duration::from_secs(15),
    )?;
    if out.code == 0 {
        Ok(())
    } else {
        Err(format!(
            "tccutil failed: {}",
            format!("{}{}", out.stdout, out.stderr).trim()
        ))
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Local wall-clock time for `log show --start`, from `date` (no time-zone library here).
fn local_stamp_now() -> String {
    run("/bin/date", &["+%Y-%m-%d %H:%M:%S"], Duration::from_secs(5))
        .map(|o| o.stdout.trim().to_string())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    const LOG: &str = r#"{"timestamp":"2026-11-20 23:34:07.989111+0100","eventMessage":"Active activity attributions changed to [\"cam:com.microsoft.VSCode\"]"}
{"timestamp":"2026-11-20 23:34:09.089000+0100","eventMessage":"Active activity attributions changed to [\"cam:com.microsoft.VSCode\", \"mic:us.zoom.xos\"]"}
{"timestamp":"2026-11-20 23:35:00.500000+0100","eventMessage":"Active activity attributions changed to [\"mic:us.zoom.xos\"]"}
not json
{"timestamp":"2026-11-20 23:36:00.000000+0100","eventMessage":"something else"}"#;

    #[test]
    fn reads_timestamps_with_offsets() {
        // 2026-11-20 22:34:07.989 UTC
        let utc = (days_from_iso("2026-11-20").unwrap() * 86_400 + 22 * 3600 + 34 * 60 + 7) as u64
            * 1000
            + 989;
        assert_eq!(
            parse_timestamp("2026-11-20 23:34:07.989111+0100"),
            Some(utc)
        );
        assert_eq!(parse_timestamp("2026-11-20 17:34:07.989-0500"), Some(utc));
        assert_eq!(parse_timestamp("garbage"), None);
    }

    #[test]
    fn turns_attribution_changes_into_sessions() {
        let parsed = parse_log(LOG);
        assert_eq!(parsed.len(), 3);
        assert_eq!(parsed[0].0, "2026-11-20 23:34:07");
        let changes: Vec<Change> = parsed.into_iter().map(|(_, c)| c).collect();
        let sessions = sessions_from(&changes);
        let cam = sessions.iter().find(|s| s.kind == "camera").unwrap();
        assert_eq!(cam.app.bundle_id, "com.microsoft.VSCode");
        assert_eq!(cam.start_ms, changes[0].ms);
        assert_eq!(cam.end_ms, Some(changes[2].ms));
        let mic = sessions.iter().find(|s| s.kind == "microphone").unwrap();
        assert_eq!(
            (mic.start_ms, mic.end_ms),
            (changes[1].ms, None),
            "still in use"
        );
    }

    #[test]
    fn reads_privacy_database_rows() {
        let json = r#"[{"service":"kTCCServiceCamera","client":"us.zoom.xos","auth_value":2,"last_modified":1795000000},
            {"service":"kTCCServiceMicrophone","client":"com.example.app","auth_value":0,"last_modified":null},
            {"service":"kTCCServiceScreenCapture","client":"/usr/local/bin/tool","auth_value":3,"last_modified":1},
            {"service":"kTCCServiceCamera","client":"x","auth_value":1,"last_modified":1}]"#;
        let rows = parse_tcc_json(json).unwrap();
        assert_eq!(rows.len(), 3, "unknown auth values are skipped");
        assert_eq!(
            rows[0],
            (
                "camera".into(),
                "us.zoom.xos".into(),
                "allowed".into(),
                Some(1_795_000_000_000)
            )
        );
        assert_eq!(rows[1].2, "denied");
        assert_eq!(rows[2].0, "screen");
        assert!(parse_tcc_json("").unwrap().is_empty());
    }

    #[test]
    fn names_and_ids() {
        assert_eq!(friendly_name("com.apple.systemuiserver"), "systemuiserver");
        assert_eq!(friendly_name("us.zoom.xos"), "xos");
        assert!(valid_bundle_id("com.google.Chrome"));
        assert!(!valid_bundle_id("x'; drop"));
        assert!(reset_access("location", "com.apple.weather").is_err());
        assert!(reset_access("camera", "bad id!").is_err());
    }

    #[test]
    fn live_report_on_this_mac() {
        if std::env::consts::OS != "macos" {
            return;
        }
        let report = Monitor::default().report(72);
        assert!(
            report.supported && report.error.is_none(),
            "{:?}",
            report.error
        );
        assert!(report.grants.is_some() || report.grants_error.is_some());
    }
}
