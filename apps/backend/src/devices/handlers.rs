use axum::{
    extract::{Path, State},
    routing::{get, post},
    Json, Router,
};
use uuid::Uuid;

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
    Json(dto): Json<RegisterDeviceDto>,
) -> Result<Json<Device>, AppError> {
    Ok(Json(service::register(&state.db, dto).await?))
}

async fn find_one(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<Json<Device>, AppError> {
    Ok(Json(service::find_by_id(&state.db, id).await?))
}

async fn update(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Json(dto): Json<UpdateDeviceDto>,
) -> Result<Json<Device>, AppError> {
    Ok(Json(service::update(&state.db, id, dto).await?))
}
