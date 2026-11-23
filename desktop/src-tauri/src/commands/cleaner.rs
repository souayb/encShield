use desktop_core::cleaner::{CleanRequest, CleanResult, CleanerCandidate};
use desktop_core::project_cleaner::{self, ProjectScan, ProjectScanPlan};
use std::{
    path::Path,
    sync::{Arc, Mutex},
};
use tauri::State;

use super::blocking;

#[tauri::command]
pub async fn scan_cleaner_candidates() -> Result<Vec<CleanerCandidate>, String> {
    blocking(desktop_core::cleaner::scan_cleaner_candidates).await
}

#[tauri::command]
pub async fn clean_items(request: CleanRequest) -> Result<Vec<CleanResult>, String> {
    blocking(move || desktop_core::cleaner::clean_items(request)).await
}

#[derive(Default)]
pub struct ProjectCleanerState(Arc<Mutex<Option<ProjectScanPlan>>>);

#[tauri::command]
pub async fn scan_project_artifacts(
    root: String,
    state: State<'_, ProjectCleanerState>,
) -> Result<ProjectScan, String> {
    let state = Arc::clone(&state.0);
    blocking(move || {
        let mut current = state
            .lock()
            .map_err(|_| "Could not access the project cleaner.")?;
        *current = None;
        let plan = project_cleaner::scan(Path::new(&root))?;
        let report = plan.report.clone();
        *current = Some(plan);
        Ok(report)
    })
    .await?
}

#[tauri::command]
pub async fn clean_project_artifacts(
    scan_id: u64,
    ids: Vec<usize>,
    state: State<'_, ProjectCleanerState>,
) -> Result<Vec<CleanResult>, String> {
    let state = Arc::clone(&state.0);
    blocking(move || {
        let mut current = state
            .lock()
            .map_err(|_| "Could not access the project cleaner.")?;
        current
            .as_mut()
            .ok_or("Scan a project folder before cleaning.")?
            .clean(scan_id, &ids)
    })
    .await?
}
