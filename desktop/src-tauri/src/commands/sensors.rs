use std::sync::{Arc, Mutex};

use desktop_core::sensors::{self, SensorMonitor, SensorReport};
use tauri::State;

use super::blocking;

/// Keeps the camera/microphone usage history between polls.
#[derive(Default)]
pub struct SensorState(Arc<Mutex<SensorMonitor>>);

#[tauri::command]
pub async fn get_sensor_report(
    state: State<'_, SensorState>,
    hours: u32,
) -> Result<SensorReport, String> {
    let monitor = state.0.clone();
    blocking(move || {
        monitor
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .report(hours)
    })
    .await
}

#[tauri::command]
pub async fn reset_sensor_access(kind: String, bundle_id: String) -> Result<(), String> {
    blocking(move || sensors::reset_access(&kind, &bundle_id)).await?
}

#[tauri::command]
pub fn open_privacy_pane(pane: String) -> Result<(), String> {
    sensors::open_privacy_pane(&pane)
}
