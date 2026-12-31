use desktop_core::threat::{self, Investigation, QuarantineItem, ScanResult};

use super::blocking;

#[tauri::command]
pub async fn investigate_program(path: String) -> Result<Investigation, String> {
    blocking(move || threat::investigate(&path)).await?
}

#[tauri::command]
pub async fn stop_program(path: String) -> Result<usize, String> {
    blocking(move || threat::stop_program(&path)).await?
}

#[tauri::command]
pub async fn defender_scan(path: String) -> Result<ScanResult, String> {
    blocking(move || threat::defender_scan(&path)).await?
}

#[tauri::command]
pub async fn block_program_network(path: String) -> Result<(), String> {
    blocking(move || threat::block_network(&path)).await?
}

#[tauri::command]
pub async fn disable_program_task(
    path: String,
    task_path: String,
    task_name: String,
) -> Result<(), String> {
    blocking(move || threat::disable_scheduled_task(&path, &task_path, &task_name)).await?
}

#[tauri::command]
pub async fn quarantine_program(path: String) -> Result<QuarantineItem, String> {
    blocking(move || threat::quarantine(&path)).await?
}

#[tauri::command]
pub async fn list_quarantine() -> Result<Vec<QuarantineItem>, String> {
    blocking(threat::list_quarantine).await?
}

#[tauri::command]
pub async fn restore_quarantined(id: String) -> Result<(), String> {
    blocking(move || threat::restore_quarantined(&id)).await?
}

#[tauri::command]
pub async fn delete_quarantined(id: String) -> Result<(), String> {
    blocking(move || threat::delete_quarantined(&id)).await?
}
