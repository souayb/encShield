use axum::{
    extract::{Path, State},
    routing::{get, post},
    Json, Router,
};
use uuid::Uuid;

use crate::auth::AuthUser;
use crate::error::AppError;
use crate::state::AppState;

use super::dto::RegisterPushTokenDto;
use super::entity::MonitoringEvent;
use super::service;

pub fn router() -> Router<AppState> {
    Router::new()
        .route(
            "/devices/:id/notifications/register",
            post(register_push_token),
        )
        .route("/devices/:id/monitoring-events", get(recent_events))
}

async fn register_push_token(
    State(state): State<AppState>,
    AuthUser(user_id): AuthUser,
    Path(device_id): Path<Uuid>,
    Json(dto): Json<RegisterPushTokenDto>,
) -> Result<(), AppError> {
    crate::devices::ensure_owned(&state.db, user_id, device_id).await?;
    service::register_push_token(&state.db, device_id, dto).await
}

async fn recent_events(
    State(state): State<AppState>,
    AuthUser(user_id): AuthUser,
    Path(device_id): Path<Uuid>,
) -> Result<Json<Vec<MonitoringEvent>>, AppError> {
    crate::devices::ensure_owned(&state.db, user_id, device_id).await?;
    Ok(Json(service::recent_events(&state.db, device_id).await?))
}
