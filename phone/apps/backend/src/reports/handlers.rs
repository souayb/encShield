use axum::{
    extract::{Path, State},
    routing::{get, post},
    Json, Router,
};
use serde::Serialize;
use uuid::Uuid;

use crate::auth::AuthUser;
use crate::error::AppError;
use crate::state::AppState;

use super::entity::Report;
use super::service;

#[derive(Debug, Serialize)]
pub struct ReportWithUrl {
    #[serde(flatten)]
    pub report: Report,
    pub url: String,
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/scans/:id/report", post(generate))
        .route("/reports/:id", get(find_one))
}

async fn generate(
    State(state): State<AppState>,
    AuthUser(user_id): AuthUser,
    Path(scan_id): Path<Uuid>,
) -> Result<Json<ReportWithUrl>, AppError> {
    crate::scans::find_scan(&state.db, user_id, scan_id).await?;
    let report = service::generate(&state.db, scan_id).await?;
    let url = service::signed_url_for(&report).await?;
    Ok(Json(ReportWithUrl { report, url }))
}

async fn find_one(
    State(state): State<AppState>,
    AuthUser(user_id): AuthUser,
    Path(id): Path<Uuid>,
) -> Result<Json<Report>, AppError> {
    Ok(Json(service::find_by_id(&state.db, user_id, id).await?))
}
