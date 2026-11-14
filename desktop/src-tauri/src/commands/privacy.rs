use desktop_core::privacy::{self, PrivacyInfo, PrivacyReport};

use super::blocking;

#[tauri::command]
pub fn get_privacy_info() -> PrivacyInfo {
    privacy::info()
}

/// Blocks for the capture length plus the admin prompt, so it must run on the
/// blocking pool. Failures (declined prompt, missing tool) come back inside the report.
#[tauri::command]
pub async fn run_privacy_capture(seconds: u32) -> Result<PrivacyReport, String> {
    blocking(move || privacy::run_capture(seconds)).await
}
