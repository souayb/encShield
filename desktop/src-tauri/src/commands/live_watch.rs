use desktop_core::live_watch::{self, LiveReport, LiveWatch};
use tauri::State;

/// The live RCE watch runs from app start to exit (a cheap background check, ~10 times a second).
pub struct LiveWatchState(LiveWatch);

impl Default for LiveWatchState {
    fn default() -> Self {
        Self(LiveWatch::start())
    }
}

#[tauri::command]
pub fn get_live_report(state: State<'_, LiveWatchState>) -> LiveReport {
    state.0.report()
}

/// Starts a harmless process that looks like a reverse shell, to show detection working.
#[tauri::command]
pub fn run_live_self_test() -> Result<u32, String> {
    live_watch::self_test()
}
