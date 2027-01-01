use std::sync::{Arc, Mutex};

use desktop_core::network::{NetworkMonitor, NetworkSnapshot};
use tauri::State;

use super::blocking;

/// Keeps the DNS-name and signature caches alive across polls.
#[derive(Default)]
pub struct NetworkState(Arc<Mutex<NetworkMonitor>>);

#[tauri::command]
pub async fn get_network_snapshot(
    state: State<'_, NetworkState>,
) -> Result<NetworkSnapshot, String> {
    let monitor = state.0.clone();
    blocking(move || {
        monitor
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .snapshot()
    })
    .await
}

/// Starts the macOS site-name watcher. The password prompt is answered outside the monitor's
/// lock, so the Network page keeps polling while it's open.
#[tauri::command]
pub async fn start_site_watch(state: State<'_, NetworkState>) -> Result<(), String> {
    let monitor = state.0.clone();
    let dns = monitor
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .dns_handle();
    let watch = blocking(move || {
        desktop_core::macos::site_watch::SiteWatch::start(move |names| {
            desktop_core::network::learn_names(&dns, names)
        })
    })
    .await??;
    monitor
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .install_site_watch(watch);
    Ok(())
}

#[tauri::command]
pub async fn stop_site_watch(state: State<'_, NetworkState>) -> Result<(), String> {
    let monitor = state.0.clone();
    blocking(move || {
        monitor
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .stop_site_watch()
    })
    .await
}

/// Remembers which history databases were read, so unchanged ones aren't copied again.
#[derive(Default)]
pub struct HistoryState(Arc<Mutex<desktop_core::browser_history::HistoryReader>>);

/// Sites visited in browsers since `since_ms` (only asked for while the watchlist has a rule).
#[tauri::command]
pub async fn get_site_visits(
    state: State<'_, HistoryState>,
    since_ms: u64,
) -> Result<desktop_core::browser_history::SiteVisits, String> {
    let reader = state.0.clone();
    blocking(move || {
        reader
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .visits_since(since_ms)
    })
    .await
}
