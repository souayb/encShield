use std::sync::{Arc, Mutex};

use desktop_core::network::{NetworkMonitor, NetworkSnapshot};
use tauri::State;

use super::blocking;

/// Keeps the DNS-name and signature caches alive across polls.
#[derive(Default)]
pub struct NetworkState(Arc<Mutex<NetworkMonitor>>);

#[tauri::command]
pub async fn get_network_snapshot(state: State<'_, NetworkState>) -> Result<NetworkSnapshot, String> {
    let monitor = state.0.clone();
    blocking(move || monitor.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).snapshot()).await
}
