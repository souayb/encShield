use chrono::{DateTime, Utc};
use sqlx::PgPool;
use uuid::Uuid;

use crate::error::{AppError, AppResult};

use super::dto::SubmitScanDto;
use super::entity::ScanResult;

const SCAN_TYPES: [&str; 5] = ["quick", "full_device", "network", "privacy", "config_review"];
const HISTORY_MAX: i64 = 200;

pub async fn submit(db: &PgPool, user_id: Uuid, dto: SubmitScanDto) -> AppResult<ScanResult> {
    if !SCAN_TYPES.contains(&dto.scan_type.as_str()) {
        return Err(AppError::Validation(format!(
            "scanType must be one of {}",
            SCAN_TYPES.join(", ")
        )));
    }
    if !(0..=100).contains(&dto.overall_score) {
        return Err(AppError::Validation("overallScore must be between 0 and 100".into()));
    }

    // Inserting through the devices row means a scan can only land on a device the caller owns.
    let scan: Option<ScanResult> = sqlx::query_as(
        r#"
        INSERT INTO scan_results
            (device_id, scan_type, overall_score, score_band, category_scores, findings, raw_ruleset_version)
        SELECT d.id, $2, $3, $4, $5, $6, $7 FROM devices d WHERE d.id = $1 AND d.user_id = $8
        RETURNING *
        "#,
    )
    .bind(dto.device_id)
    .bind(&dto.scan_type)
    .bind(dto.overall_score)
    .bind(&dto.score_band)
    .bind(&dto.category_scores)
    .bind(&dto.findings)
    .bind(&dto.raw_ruleset_version)
    .bind(user_id)
    .fetch_optional(db)
    .await?;

    scan.ok_or_else(|| AppError::NotFound("device not found".into()))
}

pub async fn find_by_id(db: &PgPool, user_id: Uuid, id: Uuid) -> AppResult<ScanResult> {
    sqlx::query_as(
        r#"
        SELECT s.* FROM scan_results s JOIN devices d ON d.id = s.device_id
        WHERE s.id = $1 AND d.user_id = $2
        "#,
    )
    .bind(id)
    .bind(user_id)
    .fetch_optional(db)
    .await?
    .ok_or_else(|| AppError::NotFound("scan not found".into()))
}

pub async fn history(
    db: &PgPool,
    user_id: Uuid,
    device_id: Uuid,
    since: Option<DateTime<Utc>>,
    limit: Option<i64>,
) -> AppResult<Vec<ScanResult>> {
    crate::devices::ensure_owned(db, user_id, device_id).await?;
    let limit = limit.unwrap_or(50).clamp(1, HISTORY_MAX);
    let rows = sqlx::query_as(
        r#"
        SELECT * FROM scan_results
        WHERE device_id = $1 AND ($2::timestamptz IS NULL OR created_at >= $2)
        ORDER BY created_at DESC
        LIMIT $3
        "#,
    )
    .bind(device_id)
    .bind(since)
    .bind(limit)
    .fetch_all(db)
    .await?;

    Ok(rows)
}
