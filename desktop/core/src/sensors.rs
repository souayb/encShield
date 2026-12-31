//! Which apps use, or may use, the camera, microphone, screen recording and location.
//!
//! macOS (`crate::macos::sensors`) has two sources:
//! - Use: every time an app turns one of these on or off, Control Center logs it for the
//!   menu-bar privacy indicators ("Active activity attributions changed to ["cam:…", "mic:…"]").
//!   Readable without special permission, so "in use now" and recent sessions always work.
//! - Permission: the privacy database (TCC.db) lists every app allowed or denied. macOS
//!   protects it: reading it needs Full Disk Access, and the report says so when it's missing.
//!
//! Windows reads the current user's recorded capability access from the ConsentStore.
//! The store keeps the latest use of each capability by each app.

use serde::{Deserialize, Serialize};

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SensorApp {
    pub bundle_id: String,
    pub name: String,
    pub path: Option<String>,
    /// Part of the operating system.
    pub system: bool,
}

#[derive(Debug, Deserialize, Serialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct SensorSession {
    /// `camera`, `microphone`, `screen` or `location`.
    pub kind: String,
    pub app: SensorApp,
    pub start_ms: u64,
    /// `None` while still in use.
    pub end_ms: Option<u64>,
}

#[derive(Debug, Deserialize, Serialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct SensorGrant {
    pub kind: String,
    pub app: SensorApp,
    /// `allowed`, `denied` or `limited`.
    pub access: String,
    pub changed_ms: Option<u64>,
}

#[derive(Debug, Deserialize, Serialize, Clone, Default)]
#[serde(rename_all = "camelCase")]
pub struct SensorReport {
    pub supported: bool,
    /// Restricts the UI to the capabilities exposed by the current Windows account.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub available_kinds: Option<Vec<String>>,
    /// In use right now.
    pub active: Vec<SensorSession>,
    /// Sessions that overlap the requested window, newest first.
    pub sessions: Vec<SensorSession>,
    /// How far back the usage history goes.
    pub history_since_ms: u64,
    /// `None` when the permission list couldn't be read (see `grants_error`).
    pub grants: Option<Vec<SensorGrant>>,
    /// `full-disk-access` when macOS blocked reading the privacy database, else a message.
    pub grants_error: Option<String>,
    pub error: Option<String>,
}

/// Keeps the usage history between polls so each refresh only reads new log entries.
#[derive(Default)]
pub struct SensorMonitor {
    #[cfg(target_os = "macos")]
    inner: crate::macos::sensors::Monitor,
}

impl SensorMonitor {
    pub fn report(&mut self, hours: u32) -> SensorReport {
        #[cfg(target_os = "macos")]
        return self.inner.report(hours);
        #[cfg(windows)]
        {
            let hours = hours.clamp(1, 72).to_string();
            let result = crate::powershell::run_script(
                include_str!("../scripts/sensors.ps1"),
                &[("ENCSHIELD_SENSOR_HOURS", &hours)],
                std::time::Duration::from_secs(10),
            )
            .and_then(|report| serde_json::from_str(&report).map_err(|error| error.to_string()));
            result.unwrap_or_else(|error| SensorReport {
                error: Some(format!("Could not read Windows privacy activity. {error}")),
                ..Default::default()
            })
        }
        #[cfg(not(any(windows, target_os = "macos")))]
        {
            let _ = hours;
            SensorReport {
                error: Some(
                    "Camera and microphone activity is available on Windows and macOS.".into(),
                ),
                ..Default::default()
            }
        }
    }
}

/// Makes the app ask again before it can use the camera / microphone / screen recording
/// (`tccutil reset`). Nothing else is changed.
pub fn reset_access(kind: &str, bundle_id: &str) -> Result<(), String> {
    if std::env::consts::OS != "macos" {
        return Err("Resetting access is currently available on macOS".into());
    }
    crate::macos::sensors::reset_access(kind, bundle_id)
}

/// Opens a System Settings privacy pane (fixed list, so nothing else can be opened).
pub fn open_privacy_pane(pane: &str) -> Result<(), String> {
    if cfg!(windows) {
        let url = match pane {
            "camera" => "ms-settings:privacy-webcam",
            "microphone" => "ms-settings:privacy-microphone",
            "screen" => "ms-settings:privacy-graphicscaptureprogrammatic",
            "location" => "ms-settings:privacy-location",
            _ => return Err("Unknown Windows privacy pane".into()),
        };
        return std::process::Command::new("explorer.exe")
            .arg(url)
            .spawn()
            .map(|_| ())
            .map_err(|e| e.to_string());
    }
    if std::env::consts::OS != "macos" {
        return Err("Opening privacy settings is available on Windows and macOS.".into());
    }
    let anchor = match pane {
        "full-disk-access" => "Privacy_AllFiles",
        "camera" => "Privacy_Camera",
        "microphone" => "Privacy_Microphone",
        "screen" => "Privacy_ScreenCapture",
        "location" => "Privacy_LocationServices",
        _ => return Err("Unknown privacy pane".into()),
    };
    let url = format!("x-apple.systempreferences:com.apple.preference.security?{anchor}");
    std::process::Command::new("/usr/bin/open")
        .arg(url)
        .spawn()
        .map(|_| ())
        .map_err(|e| e.to_string())
}
