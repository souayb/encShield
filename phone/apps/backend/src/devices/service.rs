use sqlx::PgPool;
use uuid::Uuid;

use crate::error::{AppError, AppResult};

use super::dto::{RegisterDeviceDto, UpdateDeviceDto};
use super::entity::Device;

/// Registers a device to the caller, or re-registers one the caller already owns.
/// An install_id claimed by another account is refused rather than taken over.
pub async fn register(db: &PgPool, user_id: Uuid, dto: RegisterDeviceDto) -> AppResult<Device> {
    if dto.platform != "ios" && dto.platform != "android" {
        return Err(AppError::Validation(
            "platform must be ios or android".into(),
        ));
    }
    if dto.install_id.trim().is_empty() {
        return Err(AppError::Validation("installId must not be empty".into()));
    }

    let device: Option<Device> = sqlx::query_as(
        r#"
        INSERT INTO devices (user_id, platform, model, os_version, install_id, last_seen_at)
        VALUES ($1, $2, $3, $4, $5, now())
        ON CONFLICT (install_id) DO UPDATE SET
            user_id = EXCLUDED.user_id,
            platform = EXCLUDED.platform,
            model = EXCLUDED.model,
            os_version = EXCLUDED.os_version,
            last_seen_at = now(),
            updated_at = now()
        WHERE devices.user_id IS NULL OR devices.user_id = EXCLUDED.user_id
        RETURNING *
        "#,
    )
    .bind(user_id)
    .bind(&dto.platform)
    .bind(&dto.model)
    .bind(&dto.os_version)
    .bind(&dto.install_id)
    .fetch_optional(db)
    .await?;

    device.ok_or_else(|| AppError::Conflict("device is registered to another account".into()))
}

pub async fn find_by_id(db: &PgPool, user_id: Uuid, id: Uuid) -> AppResult<Device> {
    sqlx::query_as("SELECT * FROM devices WHERE id = $1 AND user_id = $2")
        .bind(id)
        .bind(user_id)
        .fetch_optional(db)
        .await?
        .ok_or_else(|| AppError::NotFound("device not found".into()))
}

/// Fails with 404 unless the device exists and belongs to the caller. Other modules use it
/// before reading or writing anything keyed by a device id.
pub async fn ensure_owned(db: &PgPool, user_id: Uuid, id: Uuid) -> AppResult<()> {
    find_by_id(db, user_id, id).await.map(|_| ())
}

pub async fn update(db: &PgPool, user_id: Uuid, id: Uuid, dto: UpdateDeviceDto) -> AppResult<Device> {
    sqlx::query_as(
        r#"
        UPDATE devices SET
            model = COALESCE($3, model),
            os_version = COALESCE($4, os_version),
            updated_at = now()
        WHERE id = $1 AND user_id = $2
        RETURNING *
        "#,
    )
    .bind(id)
    .bind(user_id)
    .bind(&dto.model)
    .bind(&dto.os_version)
    .fetch_optional(db)
    .await?
    .ok_or_else(|| AppError::NotFound("device not found".into()))
}
