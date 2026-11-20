use serde_json::Value;

use super::blocking;

#[tauri::command]
pub async fn list_installed_apps() -> Result<Value, String> {
    blocking(desktop_core::advanced::list_installed_apps).await?
}

#[tauri::command]
pub async fn uninstall_app(id: String) -> Result<(), String> {
    blocking(move || desktop_core::advanced::uninstall_app(&id)).await?
}

#[tauri::command]
pub async fn list_drivers() -> Result<Value, String> {
    blocking(desktop_core::advanced::list_drivers).await?
}

#[tauri::command]
pub async fn get_power_info() -> Result<Value, String> {
    blocking(desktop_core::advanced::get_power_info).await?
}
