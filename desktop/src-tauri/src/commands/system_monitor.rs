use std::sync::{Arc, Mutex, OnceLock};

use desktop_core::system_monitor::{SystemMonitor, SystemSnapshot};
use tauri::State;

use super::blocking;

/// One sampler shared across polls so CPU usage is measured over the poll
/// interval. Created lazily on first use: priming it sleeps briefly, which
/// shouldn't delay the window from appearing.
#[derive(Default)]
pub struct MonitorState(Arc<OnceLock<Mutex<SystemMonitor>>>);

impl MonitorState {
    fn with<T>(&self, f: impl FnOnce(&mut SystemMonitor) -> T) -> T {
        let monitor = self.0.get_or_init(|| Mutex::new(SystemMonitor::new()));
        // A panic mid-refresh leaves sysinfo's state usable; don't poison the app.
        let mut guard = monitor
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        f(&mut *guard)
    }
}

#[tauri::command]
pub async fn get_system_snapshot(state: State<'_, MonitorState>) -> Result<SystemSnapshot, String> {
    let shared = MonitorState(state.0.clone());
    blocking(move || shared.with(|monitor| monitor.snapshot())).await
}

#[tauri::command]
pub async fn kill_process(state: State<'_, MonitorState>, pid: u32) -> Result<(), String> {
    let shared = MonitorState(state.0.clone());
    blocking(move || shared.with(|monitor| monitor.kill_process(pid))).await?
}
