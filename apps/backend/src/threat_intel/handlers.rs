use axum::{extract::State, routing::post, Json, Router};

use crate::auth::AuthUser;
use crate::error::AppError;
use crate::state::AppState;

use super::dto::{ThreatIntelCheckDto, ThreatIntelVerdict};
use super::service;

pub fn router() -> Router<AppState> {
    Router::new().route("/threat-intel/check", post(check))
}

async fn check(
    State(state): State<AppState>,
    AuthUser(user_id): AuthUser,
    Json(dto): Json<ThreatIntelCheckDto>,
) -> Result<Json<ThreatIntelVerdict>, AppError> {
    Ok(Json(service::check(&state, dto, user_id).await?))
}
