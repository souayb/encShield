use desktop_core::cleaner::{CleanRequest, CleanResult, CleanerCandidate};

#[tauri::command]
pub fn scan_cleaner_candidates() -> Vec<CleanerCandidate> {
    desktop_core::cleaner::scan_cleaner_candidates()
}

#[tauri::command]
pub fn clean_items(request: CleanRequest) -> Vec<CleanResult> {
    desktop_core::cleaner::clean_items(request)
}
