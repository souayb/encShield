//! Sites visited in web browsers, from their history databases, for the Network watchlist.
//!
//! The site-name watcher (macOS) and Windows' DNS cache see which sites apps connect to, but
//! miss lookups made over encrypted DNS; browser history has the exact site and time. Private
//! and incognito windows keep no history, so the two sources complement each other.
//!
//! Only the site name and time leave this module, never the full address or page title.
//! Databases are read from a copy (browsers keep them locked), and only when they changed.
//! Safari's history is protected by macOS: it needs Full Disk Access, which is reported rather
//! than worked around. Nothing here runs unless the watchlist has a rule (the page asks for it).

use rusqlite::{Connection, OpenFlags};
use serde::Serialize;
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Serialize, Clone, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SiteVisit {
    pub at_ms: u64,
    pub host: String,
    pub browser: String,
    /// On the bundled adult-site list (`content_filter`).
    pub adult: bool,
}

#[derive(Debug, Serialize, Clone, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct HistorySource {
    pub browser: String,
    /// `ok`, `needsAccess` (Safari without Full Disk Access) or `error`.
    pub status: &'static str,
    pub detail: Option<String>,
}

#[derive(Debug, Serialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct SiteVisits {
    pub visits: Vec<SiteVisit>,
    pub sources: Vec<HistorySource>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Chromium,
    Firefox,
    Safari,
}

struct Profile {
    browser: String,
    kind: Kind,
    db: PathBuf,
}

/// The newest visit per (browser, site) since `since_ms`, newest first.
pub struct HistoryReader {
    /// Per database: modification stamp, the `since` it was read from, and what it returned.
    cache: HashMap<PathBuf, (Option<SystemTime>, u64, Vec<SiteVisit>)>,
    scratch: PathBuf,
}

impl Default for HistoryReader {
    fn default() -> Self {
        Self {
            cache: HashMap::new(),
            scratch: std::env::temp_dir()
                .join(format!("desktop-analyser-history-{}", std::process::id())),
        }
    }
}

const MAX_ROWS: usize = 20_000;

impl HistoryReader {
    pub fn visits_since(&mut self, since_ms: u64) -> SiteVisits {
        let mut visits = Vec::new();
        let (found, blocked) = profiles();
        let mut sources: Vec<HistorySource> = blocked
            .into_iter()
            .map(|browser| HistorySource {
                detail: Some(needs_access(&browser)),
                browser,
                status: "needsAccess",
            })
            .collect();
        for profile in found {
            let stamp = modified(&profile.db);
            let cached = self
                .cache
                .get(&profile.db)
                .filter(|(s, from, _)| *s == stamp && stamp.is_some() && since_ms >= *from);
            let result = match cached {
                Some((_, _, list)) => Ok(list
                    .iter()
                    .filter(|v| v.at_ms > since_ms)
                    .cloned()
                    .collect()),
                None => read_profile(&profile, since_ms, &self.scratch),
            };
            let source = sources.iter_mut().find(|s| s.browser == profile.browser);
            match result {
                Ok(list) => {
                    self.cache
                        .insert(profile.db.clone(), (stamp, since_ms, list.clone()));
                    visits.extend(list);
                    if source.is_none() {
                        sources.push(HistorySource {
                            browser: profile.browser.clone(),
                            status: "ok",
                            detail: None,
                        });
                    }
                }
                Err((status, detail)) => match source {
                    Some(s) if s.status == "ok" => {}
                    Some(s) => s.detail = Some(detail),
                    None => sources.push(HistorySource {
                        browser: profile.browser.clone(),
                        status,
                        detail: Some(detail),
                    }),
                },
            }
        }
        let _ = fs::remove_dir_all(&self.scratch);
        SiteVisits {
            visits: newest_per_site(visits),
            sources,
        }
    }
}

fn modified(db: &Path) -> Option<SystemTime> {
    let main = fs::metadata(db).and_then(|m| m.modified()).ok()?;
    let wal = fs::metadata(wal_path(db)).and_then(|m| m.modified()).ok();
    Some(wal.map_or(main, |w| w.max(main)))
}

fn wal_path(db: &Path) -> PathBuf {
    let mut p = db.as_os_str().to_owned();
    p.push("-wal");
    PathBuf::from(p)
}

fn newest_per_site(visits: Vec<SiteVisit>) -> Vec<SiteVisit> {
    let mut best: HashMap<(String, String), SiteVisit> = HashMap::new();
    for v in visits {
        let key = (v.browser.clone(), v.host.clone());
        if best.get(&key).is_none_or(|b| v.at_ms > b.at_ms) {
            best.insert(key, v);
        }
    }
    let mut out: Vec<SiteVisit> = best.into_values().collect();
    out.sort_by(|a, b| b.at_ms.cmp(&a.at_ms).then_with(|| a.host.cmp(&b.host)));
    out
}

/// The site name in a web address; `None` for anything but http(s).
pub fn host_of(url: &str) -> Option<String> {
    let rest = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))?;
    let authority = rest.split(['/', '?', '#']).next()?;
    let host = authority.rsplit('@').next()?;
    let host = if host.starts_with('[') {
        host.split(']').next()?.trim_start_matches('[')
    } else {
        host.split(':').next()?
    };
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    (!host.is_empty()).then_some(host)
}

type ReadError = (&'static str, String);

fn needs_access(browser: &str) -> String {
    format!("macOS protects {browser}'s data: give EncShield Full Disk Access in System Settings › Privacy & Security to include it.")
}

fn permission_denied(e: &std::io::Error) -> bool {
    e.kind() == std::io::ErrorKind::PermissionDenied || e.raw_os_error() == Some(1)
}

fn read_profile(
    profile: &Profile,
    since_ms: u64,
    scratch: &Path,
) -> Result<Vec<SiteVisit>, ReadError> {
    fs::create_dir_all(scratch).map_err(|e| ("error", e.to_string()))?;
    let copy = scratch.join(format!(
        "{:x}.sqlite",
        fxhash(profile.db.to_string_lossy().as_bytes())
    ));
    if let Err(e) = fs::copy(&profile.db, &copy) {
        return Err(if permission_denied(&e) {
            ("needsAccess", needs_access(&profile.browser))
        } else {
            ("error", format!("Couldn't read the history: {e}"))
        });
    }
    // Recent visits are often still in the write-ahead log.
    let wal = wal_path(&profile.db);
    let copy_wal = wal_path(&copy);
    let _ = fs::remove_file(&copy_wal);
    if wal.exists() {
        let _ = fs::copy(&wal, &copy_wal);
    }
    let rows = query(&copy, profile.kind, since_ms)
        .map_err(|e| ("error", format!("Couldn't read the history: {e}")));
    let _ = fs::remove_file(&copy);
    let _ = fs::remove_file(&copy_wal);
    Ok(rows?
        .into_iter()
        .filter_map(|(url, at_ms)| {
            let host = host_of(&url)?;
            Some(SiteVisit {
                at_ms,
                adult: crate::content_filter::is_adult(&host),
                host,
                browser: profile.browser.clone(),
            })
        })
        .collect())
}

/// Microseconds from 1601-01-01 (Chromium/Windows) to the Unix epoch.
const CHROMIUM_EPOCH_US: u64 = 11_644_473_600_000_000;
/// Seconds from 1970 to 2001-01-01 (Safari, Core Data).
const SAFARI_EPOCH_S: f64 = 978_307_200.0;

/// (url, visit time in Unix ms) for visits after `since_ms`.
fn query(db: &Path, kind: Kind, since_ms: u64) -> rusqlite::Result<Vec<(String, u64)>> {
    let conn = Connection::open_with_flags(
        db,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    let (sql, since): (&str, f64) = match kind {
        Kind::Chromium => (
            "SELECT urls.url, visits.visit_time FROM visits JOIN urls ON urls.id = visits.url WHERE visits.visit_time > ?1 ORDER BY visits.visit_time DESC LIMIT ?2",
            (since_ms * 1000 + CHROMIUM_EPOCH_US) as f64,
        ),
        Kind::Firefox => (
            "SELECT p.url, v.visit_date FROM moz_historyvisits v JOIN moz_places p ON p.id = v.place_id WHERE v.visit_date > ?1 ORDER BY v.visit_date DESC LIMIT ?2",
            (since_ms * 1000) as f64,
        ),
        Kind::Safari => (
            "SELECT i.url, v.visit_time FROM history_visits v JOIN history_items i ON i.id = v.history_item WHERE v.visit_time > ?1 ORDER BY v.visit_time DESC LIMIT ?2",
            since_ms as f64 / 1000.0 - SAFARI_EPOCH_S,
        ),
    };
    let mut stmt = conn.prepare(sql)?;
    let rows = stmt.query_map(rusqlite::params![since, MAX_ROWS as i64], |row| {
        let url: String = row.get(0)?;
        let raw: f64 = row.get(1)?;
        let ms = match kind {
            Kind::Chromium => (raw as u64).saturating_sub(CHROMIUM_EPOCH_US) / 1000,
            Kind::Firefox => raw as u64 / 1000,
            Kind::Safari => ((raw + SAFARI_EPOCH_S) * 1000.0) as u64,
        };
        Ok((url, ms))
    })?;
    rows.collect()
}

fn fxhash(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0xcbf2_9ce4_8422_2325u64, |h, b| {
        (h ^ u64::from(*b)).wrapping_mul(0x100_0000_01b3)
    })
}

/// Every browser profile with a history database on this computer, and the browsers whose
/// folders macOS wouldn't let us look into (its app-data protection).
fn profiles() -> (Vec<Profile>, Vec<String>) {
    let mut out = Vec::new();
    let mut blocked: Vec<String> = Vec::new();
    let Some(home) = dirs::home_dir() else {
        return (out, blocked);
    };
    let chromium: Vec<(&str, PathBuf)>;
    let firefox: Vec<PathBuf>;
    match std::env::consts::OS {
        "macos" => {
            let support = home.join("Library/Application Support");
            chromium = vec![
                ("Chrome", support.join("Google/Chrome")),
                ("Edge", support.join("Microsoft Edge")),
                ("Brave", support.join("BraveSoftware/Brave-Browser")),
                ("Arc", support.join("Arc/User Data")),
                ("Vivaldi", support.join("Vivaldi")),
                ("Chromium", support.join("Chromium")),
                ("Opera", support.join("com.operasoftware.Opera")),
            ];
            firefox = vec![support.join("Firefox/Profiles")];
            let safari = home.join("Library/Safari/History.db");
            // Without Full Disk Access even checking the file fails; list Safari anyway so the
            // page can say what's needed.
            if home.join("Library/Safari").exists() || safari.exists() {
                out.push(Profile {
                    browser: "Safari".into(),
                    kind: Kind::Safari,
                    db: safari,
                });
            }
        }
        "windows" => {
            let local = dirs::data_local_dir().unwrap_or_else(|| home.join("AppData/Local"));
            let roaming = dirs::data_dir().unwrap_or_else(|| home.join("AppData/Roaming"));
            chromium = vec![
                ("Chrome", local.join("Google/Chrome/User Data")),
                ("Edge", local.join("Microsoft/Edge/User Data")),
                ("Brave", local.join("BraveSoftware/Brave-Browser/User Data")),
                ("Vivaldi", local.join("Vivaldi/User Data")),
                ("Chromium", local.join("Chromium/User Data")),
                ("Opera", roaming.join("Opera Software/Opera Stable")),
            ];
            firefox = vec![roaming.join("Mozilla/Firefox/Profiles")];
        }
        _ => {
            let config = home.join(".config");
            chromium = vec![
                ("Chrome", config.join("google-chrome")),
                ("Edge", config.join("microsoft-edge")),
                ("Brave", config.join("BraveSoftware/Brave-Browser")),
                ("Vivaldi", config.join("vivaldi")),
                ("Chromium", config.join("chromium")),
            ];
            firefox = vec![
                home.join(".mozilla/firefox"),
                home.join("snap/firefox/common/.mozilla/firefox"),
            ];
        }
    }
    for (browser, base) in chromium {
        // Opera keeps History in the base folder; the others have Default and "Profile N".
        let mut dirs_to_check = vec![base.clone()];
        match fs::read_dir(&base) {
            Ok(entries) => {
                dirs_to_check.extend(entries.flatten().map(|e| e.path()).filter(|p| p.is_dir()))
            }
            Err(e) if permission_denied(&e) => {
                if !blocked.iter().any(|b| b == browser) {
                    blocked.push(browser.to_string());
                }
                continue;
            }
            Err(_) => {}
        }
        for dir in dirs_to_check {
            let db = dir.join("History");
            if db.is_file() {
                out.push(Profile {
                    browser: browser.into(),
                    kind: Kind::Chromium,
                    db,
                });
            }
        }
    }
    for base in firefox {
        if let Err(e) = fs::read_dir(&base) {
            if permission_denied(&e) && !blocked.iter().any(|b| b == "Firefox") {
                blocked.push("Firefox".into());
            }
        }
        if let Ok(entries) = fs::read_dir(&base) {
            for e in entries.flatten() {
                let db = e.path().join("places.sqlite");
                if db.is_file() {
                    out.push(Profile {
                        browser: "Firefox".into(),
                        kind: Kind::Firefox,
                        db,
                    });
                }
            }
        }
    }
    // A browser with a readable profile isn't also "blocked".
    blocked.retain(|b| !out.iter().any(|p| &p.browser == b));
    (out, blocked)
}

/// Unix milliseconds now.
pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_site_names_from_addresses() {
        assert_eq!(
            host_of("https://www.PornHub.com/view?x=1").as_deref(),
            Some("www.pornhub.com")
        );
        assert_eq!(
            host_of("http://user:pw@example.org:8080/a").as_deref(),
            Some("example.org")
        );
        assert_eq!(
            host_of("https://[2001:db8::1]:443/").as_deref(),
            Some("2001:db8::1")
        );
        assert_eq!(
            host_of("https://example.com.#top").as_deref(),
            Some("example.com")
        );
        assert_eq!(host_of("file:///Users/me/a.html"), None);
        assert_eq!(host_of("chrome://settings"), None);
    }

    fn chromium_db(path: &Path, rows: &[(&str, u64)]) {
        let c = Connection::open(path).unwrap();
        c.execute_batch("CREATE TABLE urls (id INTEGER PRIMARY KEY, url TEXT); CREATE TABLE visits (id INTEGER PRIMARY KEY, url INTEGER, visit_time INTEGER);").unwrap();
        for (i, (url, ms)) in rows.iter().enumerate() {
            c.execute(
                "INSERT INTO urls (id, url) VALUES (?1, ?2)",
                rusqlite::params![i as i64 + 1, url],
            )
            .unwrap();
            c.execute(
                "INSERT INTO visits (url, visit_time) VALUES (?1, ?2)",
                rusqlite::params![i as i64 + 1, (ms * 1000 + CHROMIUM_EPOCH_US) as i64],
            )
            .unwrap();
        }
    }

    #[test]
    fn reads_chromium_history_since_a_time_and_flags_adult_sites() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("History");
        let t = 1_764_500_000_000u64;
        chromium_db(
            &db,
            &[
                ("https://old.example/", t - 10_000),
                ("https://www.xvideos.com/video1", t + 1_000),
                ("https://news.example/a", t + 2_000),
                ("https://www.xvideos.com/video2", t + 3_000),
            ],
        );
        let profile = Profile {
            browser: "Chrome".into(),
            kind: Kind::Chromium,
            db,
        };
        let visits =
            newest_per_site(read_profile(&profile, t, &dir.path().join("scratch")).unwrap());
        assert_eq!(
            visits,
            vec![
                SiteVisit {
                    at_ms: t + 3_000,
                    host: "www.xvideos.com".into(),
                    browser: "Chrome".into(),
                    adult: true
                },
                SiteVisit {
                    at_ms: t + 2_000,
                    host: "news.example".into(),
                    browser: "Chrome".into(),
                    adult: false
                },
            ]
        );
    }

    #[test]
    fn reads_firefox_and_safari_time_formats() {
        let dir = tempfile::tempdir().unwrap();
        let t = 1_764_500_000_000u64;
        let ff = dir.path().join("places.sqlite");
        let c = Connection::open(&ff).unwrap();
        c.execute_batch("CREATE TABLE moz_places (id INTEGER PRIMARY KEY, url TEXT); CREATE TABLE moz_historyvisits (id INTEGER PRIMARY KEY, place_id INTEGER, visit_date INTEGER);").unwrap();
        c.execute(
            "INSERT INTO moz_places VALUES (1, 'https://example.porn/')",
            [],
        )
        .unwrap();
        c.execute(
            "INSERT INTO moz_historyvisits (place_id, visit_date) VALUES (1, ?1)",
            [((t + 500) * 1000) as i64],
        )
        .unwrap();
        drop(c);
        assert_eq!(
            query(&ff, Kind::Firefox, t).unwrap(),
            vec![("https://example.porn/".to_string(), t + 500)]
        );

        let sa = dir.path().join("History.db");
        let c = Connection::open(&sa).unwrap();
        c.execute_batch("CREATE TABLE history_items (id INTEGER PRIMARY KEY, url TEXT); CREATE TABLE history_visits (id INTEGER PRIMARY KEY, history_item INTEGER, visit_time REAL);").unwrap();
        c.execute(
            "INSERT INTO history_items VALUES (1, 'https://site.example/')",
            [],
        )
        .unwrap();
        c.execute(
            "INSERT INTO history_visits (history_item, visit_time) VALUES (1, ?1)",
            [(t + 250) as f64 / 1000.0 - SAFARI_EPOCH_S],
        )
        .unwrap();
        drop(c);
        let rows = query(&sa, Kind::Safari, t).unwrap();
        assert_eq!(rows[0].0, "https://site.example/");
        assert!(rows[0].1.abs_diff(t + 250) <= 1);
    }

    #[test]
    fn reports_unreadable_history_without_failing() {
        let dir = tempfile::tempdir().unwrap();
        let profile = Profile {
            browser: "Chrome".into(),
            kind: Kind::Chromium,
            db: dir.path().join("missing/History"),
        };
        assert_eq!(
            read_profile(&profile, 0, &dir.path().join("scratch"))
                .unwrap_err()
                .0,
            "error"
        );
    }
}
