use chrono::{DateTime, Utc};
use serde::Serialize;
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
#[serde(rename_all = "camelCase")]
pub struct Report {
    pub id: Uuid,
    pub scan_result_id: Uuid,
    pub storage_key: String,
    pub format: String,
    pub generated_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}
