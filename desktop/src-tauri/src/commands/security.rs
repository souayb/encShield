use desktop_core::security::SecurityReport;

use super::blocking;

#[tauri::command]
pub async fn run_security_checks() -> Result<SecurityReport, String> {
    blocking(desktop_core::security::run_security_checks).await
}
