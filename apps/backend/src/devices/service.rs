use sqlx::PgPool;
use uuid::Uuid;

use crate::error::{AppError, AppResult};

use super::dto::{RegisterDeviceDto, UpdateDeviceDto};
use super::entity::Device;

pub async fn register(db: &PgPool, dto: RegisterDeviceDto) -> AppResult<Device> {
    if dto.platform != "ios" && dto.platform != "android" {
        return Err(AppError::Validation(
            "platform must be ios or android".into(),
        ));
    }

    let device: Device = sqlx::query_as(
        r#"
        INSERT INTO devices (platform, model, os_version, install_id, last_seen_at)
        VALUES ($1, $2, $3, $4, now())
        ON CONFLICT (install_id) DO UPDATE SET
            platform = EXCLUDED.platform,
            model = EXCLUDED.model,
            os_version = EXCLUDED.os_version,
            last_seen_at = now(),
            updated_at = now()
        RETURNING *
        "#,
    )
    .bind(&dto.platform)
    .bind(&dto.model)
    .bind(&dto.os_version)
    .bind(&dto.install_id)
    .fetch_one(db)
    .await?;

    Ok(device)
}

pub async fn find_by_id(db: &PgPool, id: Uuid) -> AppResult<Device> {
    sqlx::query_as("SELECT * FROM devices WHERE id = $1")
        .bind(id)
        .fetch_optional(db)
        .await?
        .ok_or_else(|| AppError::NotFound("device not found".into()))
}

pub async fn update(db: &PgPool, id: Uuid, dto: UpdateDeviceDto) -> AppResult<Device> {
    sqlx::query_as(
        r#"
        UPDATE devices SET
            model = COALESCE($2, model),
            os_version = COALESCE($3, os_version),
            updated_at = now()
        WHERE id = $1
        RETURNING *
        "#,
    )
    .bind(id)
    .bind(&dto.model)
    .bind(&dto.os_version)
    .fetch_optional(db)
    .await?
    .ok_or_else(|| AppError::NotFound("device not found".into()))
}
