use desktop_core::disk_analyzer::DirEntryNode;

#[tauri::command]
pub fn scan_directory(path: String, max_depth: usize) -> Result<DirEntryNode, String> {
    desktop_core::disk_analyzer::scan_directory(&path, max_depth)
}
