use axum::{
    extract::{Path, State},
    routing::{get, post},
    Json, Router,
};
use uuid::Uuid;

use crate::auth::AuthUser;
use crate::error::AppError;
use crate::state::AppState;

use super::dto::{RegisterDeviceDto, UpdateDeviceDto};
use super::entity::Device;
use super::service;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/devices", post(register))
        .route("/devices/:id", get(find_one).patch(update))
}

async fn register(
    State(state): State<AppState>,
    AuthUser(user_id): AuthUser,
    Json(dto): Json<RegisterDeviceDto>,
) -> Result<Json<Device>, AppError> {
    Ok(Json(service::register(&state.db, user_id, dto).await?))
}

async fn find_one(
    State(state): State<AppState>,
    AuthUser(user_id): AuthUser,
    Path(id): Path<Uuid>,
) -> Result<Json<Device>, AppError> {
    Ok(Json(service::find_by_id(&state.db, user_id, id).await?))
}

async fn update(
    State(state): State<AppState>,
    AuthUser(user_id): AuthUser,
    Path(id): Path<Uuid>,
    Json(dto): Json<UpdateDeviceDto>,
) -> Result<Json<Device>, AppError> {
    Ok(Json(service::update(&state.db, user_id, id, dto).await?))
}
