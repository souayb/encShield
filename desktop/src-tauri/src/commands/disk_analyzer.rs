use desktop_core::disk_analyzer::DirEntryNode;

use super::blocking;

#[tauri::command]
pub async fn scan_directory(path: String, max_depth: usize) -> Result<DirEntryNode, String> {
    blocking(move || desktop_core::disk_analyzer::scan_directory(&path, max_depth)).await?
}

#[tauri::command]
pub async fn reveal_in_file_manager(path: String) -> Result<(), String> {
    blocking(move || desktop_core::fs_utils::reveal_in_file_manager(std::path::Path::new(&path)))
        .await?
}
