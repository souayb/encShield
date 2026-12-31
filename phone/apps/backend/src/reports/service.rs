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

pub async fn find_by_id(db: &PgPool, user_id: Uuid, id: Uuid) -> AppResult<Report> {
    sqlx::query_as(
        r#"
        SELECT r.* FROM reports r
        JOIN scan_results s ON s.id = r.scan_result_id
        JOIN devices d ON d.id = s.device_id
        WHERE r.id = $1 AND d.user_id = $2
        "#,
    )
        .bind(id)
        .bind(user_id)
        .fetch_optional(db)
        .await?
        .ok_or_else(|| AppError::NotFound("report not found".into()))
}

pub async fn signed_url_for(_report: &Report) -> AppResult<String> {
    Err(AppError::NotImplemented(
        "issue a time-limited signed URL from object storage".into(),
    ))
}
