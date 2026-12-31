use std::sync::{Arc, Mutex};

use desktop_core::admin_access::{AdminAccessMonitor, AdminAccessReport};
use tauri::State;

use super::blocking;

/// Keeps the administrator-access history between polls.
#[derive(Default)]
pub struct AdminAccessState(Arc<Mutex<AdminAccessMonitor>>);

#[tauri::command]
pub async fn get_admin_access(
    state: State<'_, AdminAccessState>,
    hours: u32,
) -> Result<AdminAccessReport, String> {
    let monitor = state.0.clone();
    blocking(move || {
        monitor
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .report(hours)
    })
    .await
}
