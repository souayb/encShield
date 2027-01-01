use axum::{
    extract::{Path, Query, State},
    routing::{get, post},
    Json, Router,
};
use chrono::{DateTime, Utc};
use serde::Deserialize;
use uuid::Uuid;

use crate::auth::AuthUser;
use crate::error::AppError;
use crate::state::AppState;

use super::dto::SubmitScanDto;
use super::entity::ScanResult;
use super::service;

#[derive(Debug, Deserialize)]
pub struct HistoryQuery {
    pub since: Option<DateTime<Utc>>,
    pub limit: Option<i64>,
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/scans", post(submit))
        .route("/scans/:id", get(find_one))
        .route("/devices/:id/scans", get(history))
}

async fn submit(
    State(state): State<AppState>,
    AuthUser(user_id): AuthUser,
    Json(dto): Json<SubmitScanDto>,
) -> Result<Json<ScanResult>, AppError> {
    Ok(Json(service::submit(&state.db, user_id, dto).await?))
}

async fn find_one(
    State(state): State<AppState>,
    AuthUser(user_id): AuthUser,
    Path(id): Path<Uuid>,
) -> Result<Json<ScanResult>, AppError> {
    Ok(Json(service::find_by_id(&state.db, user_id, id).await?))
}

async fn history(
    State(state): State<AppState>,
    AuthUser(user_id): AuthUser,
    Path(device_id): Path<Uuid>,
    Query(query): Query<HistoryQuery>,
) -> Result<Json<Vec<ScanResult>>, AppError> {
    Ok(Json(
        service::history(&state.db, user_id, device_id, query.since, query.limit).await?,
    ))
}
