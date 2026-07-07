use chrono::{DateTime, Utc};
use serde::Serialize;
use serde_json::Value;
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
#[serde(rename_all = "camelCase")]
pub struct MonitoringEvent {
    pub id: Uuid,
    pub device_id: Uuid,
    pub event_type: String,
    pub detail: Value,
    pub created_at: DateTime<Utc>,
}
