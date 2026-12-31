pub mod admin_access;
pub mod advanced;
pub mod ai;
pub mod cleaner;
pub mod disk_analyzer;
pub mod facelock;
pub mod firewall;
pub mod live_watch;
pub mod network;
pub mod privacy;
pub mod processes;
pub mod recovery;
pub mod security;
pub mod sensors;
pub mod server_monitoring;
pub mod startup;
pub mod system_monitor;
pub mod threat;

/// Runs blocking work (filesystem walks, PowerShell probes, sysinfo refreshes)
/// on Tauri's blocking thread pool. Synchronous `#[tauri::command]`s run on
/// the main thread, so calling desktop-core directly from one would freeze the
/// window for the whole duration of a disk scan.
pub async fn blocking<T, F>(work: F) -> Result<T, String>
where
    T: Send + 'static,
    F: FnOnce() -> T + Send + 'static,
{
    tauri::async_runtime::spawn_blocking(work)
        .await
        .map_err(|e| e.to_string())
}
