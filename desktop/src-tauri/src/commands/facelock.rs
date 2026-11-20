use serde_json::Value;

use super::blocking;

/// Runs one FaceLock command in the user's FaceLock folder (see core::facelock).
#[tauri::command]
pub async fn facelock(folder: String, args: Vec<String>) -> Result<Value, String> {
    blocking(move || desktop_core::facelock::run(&folder, &args)).await?
}

/// Installs this app's FaceLock scripts into the folder and runs FaceLock's installer.
#[tauri::command]
pub async fn facelock_update(folder: String) -> Result<String, String> {
    blocking(move || desktop_core::facelock::update(&folder)).await?
}
