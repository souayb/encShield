use desktop_core::startup::StartupReport;

use super::blocking;

#[tauri::command]
pub async fn list_startup_entries() -> Result<StartupReport, String> {
    blocking(desktop_core::startup::list_startup_entries).await?
}

#[tauri::command]
pub async fn set_startup_entry_enabled(id: String, enabled: bool) -> Result<(), String> {
    blocking(move || desktop_core::startup::set_startup_entry_enabled(&id, enabled)).await?
}
