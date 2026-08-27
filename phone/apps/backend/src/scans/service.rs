use chrono::{DateTime, Utc};
use sqlx::PgPool;
use uuid::Uuid;

use crate::error::{AppError, AppResult};

use super::dto::SubmitScanDto;
use super::entity::ScanResult;

pub async fn submit(db: &PgPool, dto: SubmitScanDto) -> AppResult<ScanResult> {
    let scan = sqlx::query_as(
        r#"
        INSERT INTO scan_results
            (device_id, scan_type, overall_score, score_band, category_scores, findings, raw_ruleset_version)
        VALUES ($1, $2, $3, $4, $5, $6, $7)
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
    .fetch_one(db)
    .await?;

    Ok(scan)
}

pub async fn find_by_id(db: &PgPool, id: Uuid) -> AppResult<ScanResult> {
    sqlx::query_as("SELECT * FROM scan_results WHERE id = $1")
        .bind(id)
        .fetch_optional(db)
        .await?
        .ok_or_else(|| AppError::NotFound("scan not found".into()))
}

pub async fn history(
    db: &PgPool,
    device_id: Uuid,
    since: Option<DateTime<Utc>>,
) -> AppResult<Vec<ScanResult>> {
    let rows = sqlx::query_as(
        r#"
        SELECT * FROM scan_results
        WHERE device_id = $1 AND ($2::timestamptz IS NULL OR created_at >= $2)
        ORDER BY created_at DESC
        "#,
    )
    .bind(device_id)
    .bind(since)
    .fetch_all(db)
    .await?;

    Ok(rows)
}
