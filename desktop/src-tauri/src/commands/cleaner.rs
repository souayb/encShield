use desktop_core::cleaner::{CleanRequest, CleanResult, CleanerCandidate};

use super::blocking;

#[tauri::command]
pub async fn scan_cleaner_candidates() -> Result<Vec<CleanerCandidate>, String> {
    blocking(desktop_core::cleaner::scan_cleaner_candidates).await
}

#[tauri::command]
pub async fn clean_items(request: CleanRequest) -> Result<Vec<CleanResult>, String> {
    blocking(move || desktop_core::cleaner::clean_items(request)).await
}
