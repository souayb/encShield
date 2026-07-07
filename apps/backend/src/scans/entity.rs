use chrono::{DateTime, Utc};
use serde::Serialize;
use serde_json::Value;
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
#[serde(rename_all = "camelCase")]
pub struct ScanResult {
    pub id: Uuid,
    pub device_id: Uuid,
    pub scan_type: String,
    pub overall_score: i32,
    pub score_band: String,
    pub category_scores: Value,
    pub findings: Value,
    pub raw_ruleset_version: String,
    pub created_at: DateTime<Utc>,
}
