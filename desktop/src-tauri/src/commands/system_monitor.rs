use desktop_core::system_monitor::SystemSnapshot;

#[tauri::command]
pub fn get_system_snapshot() -> SystemSnapshot {
    desktop_core::system_monitor::get_system_snapshot()
}
