use desktop_core::processes::{self, ProcessAudit};

use super::blocking;

/// Hidden processes and abnormal behaviour (a few seconds: two samples, a probe of every process id, a re-check).
#[tauri::command]
pub async fn audit_processes() -> Result<ProcessAudit, String> {
    blocking(processes::audit).await
}
