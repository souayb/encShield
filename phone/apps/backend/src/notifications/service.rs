use sqlx::PgPool;
use uuid::Uuid;

use crate::error::{AppError, AppResult};

use super::dto::RegisterPushTokenDto;
use super::entity::MonitoringEvent;

pub async fn register_push_token(
    _db: &PgPool,
    device_id: Uuid,
    dto: RegisterPushTokenDto,
) -> AppResult<()> {
    if dto.platform != "ios" && dto.platform != "android" {
        return Err(AppError::Validation(
            "platform must be ios or android".into(),
        ));
    }
    Err(AppError::NotImplemented(format!(
        "persist push token ({} chars) for device {device_id}, associate with device for APNs/FCM dispatch",
        dto.push_token.len()
    )))
}

pub async fn recent_events(db: &PgPool, device_id: Uuid) -> AppResult<Vec<MonitoringEvent>> {
    let rows = sqlx::query_as(
        "SELECT * FROM monitoring_events WHERE device_id = $1 ORDER BY created_at DESC LIMIT 50",
    )
    .bind(device_id)
    .fetch_all(db)
    .await?;

    Ok(rows)
}
