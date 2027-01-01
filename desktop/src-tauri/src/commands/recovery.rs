use desktop_core::recovery::{Preview, Recovery, SaveReport, Status, Target, Volume};
use tauri::State;

use super::blocking;

#[tauri::command]
pub async fn recovery_volumes() -> Result<Vec<Volume>, String> {
    blocking(desktop_core::recovery::volumes::list).await?
}

#[tauri::command]
pub fn recovery_start(state: State<'_, Recovery>, target: Target, deep: bool) -> Result<(), String> {
    state.start(target, deep)
}

/// Progress, plus the files found since `from` (an index into the results of `scan`).
#[tauri::command]
pub fn recovery_status(state: State<'_, Recovery>, scan: u64, from: usize) -> Status {
    state.status(scan, from)
}

#[tauri::command]
pub fn recovery_stop(state: State<'_, Recovery>) {
    state.stop();
}

#[tauri::command]
pub async fn recovery_preview(state: State<'_, Recovery>, id: usize) -> Result<Preview, String> {
    let recovery = state.inner().clone();
    blocking(move || recovery.preview(id)).await?
}

#[tauri::command]
pub async fn recovery_save(state: State<'_, Recovery>, ids: Vec<usize>, dest: String, keep_folders: bool) -> Result<SaveReport, String> {
    let recovery = state.inner().clone();
    blocking(move || recovery.save(&ids, &dest, keep_folders)).await?
}

/// Windows only: raw drives can be read only when the whole app runs as administrator.
#[tauri::command]
pub async fn recovery_restart_as_admin(app: tauri::AppHandle) -> Result<(), String> {
    blocking(desktop_core::recovery::start_as_admin).await??;
    app.exit(0);
    Ok(())
}
