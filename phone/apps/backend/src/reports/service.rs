use chrono::Utc;
use sqlx::PgPool;
use uuid::Uuid;

use crate::error::{AppError, AppResult};

use super::entity::Report;

const REPORT_TTL_DAYS: i64 = 7;

pub async fn generate(_db: &PgPool, scan_result_id: Uuid) -> AppResult<Report> {
    let storage_key = format!("reports/{scan_result_id}/{}.pdf", Utc::now().timestamp());
    Err(AppError::NotImplemented(format!(
        "render ScanResult {scan_result_id} to PDF, upload to {storage_key}, persist Report row \
         with expires_at = now + {REPORT_TTL_DAYS}d"
    )))
}

pub async fn find_by_id(db: &PgPool, id: Uuid) -> AppResult<Report> {
    sqlx::query_as("SELECT * FROM reports WHERE id = $1")
        .bind(id)
        .fetch_optional(db)
        .await?
        .ok_or_else(|| AppError::NotFound("report not found".into()))
}

pub async fn signed_url_for(_report: &Report) -> AppResult<String> {
    Err(AppError::NotImplemented(
        "issue a time-limited signed URL from object storage".into(),
    ))
}
