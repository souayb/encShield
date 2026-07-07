use axum::{extract::State, routing::post, Json, Router};

use crate::error::AppError;
use crate::state::AppState;

use super::dto::{AuthTokens, LoginDto, RefreshDto, RegisterDto};
use super::service;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/auth/register", post(register))
        .route("/auth/login", post(login))
        .route("/auth/refresh", post(refresh))
}

async fn register(
    State(state): State<AppState>,
    Json(dto): Json<RegisterDto>,
) -> Result<Json<AuthTokens>, AppError> {
    let tokens = service::register(&state.db, &state.jwt_secret, dto).await?;
    Ok(Json(tokens))
}

async fn login(
    State(state): State<AppState>,
    Json(dto): Json<LoginDto>,
) -> Result<Json<AuthTokens>, AppError> {
    let tokens = service::login(&state.db, &state.jwt_secret, dto).await?;
    Ok(Json(tokens))
}

async fn refresh(
    State(state): State<AppState>,
    Json(dto): Json<RefreshDto>,
) -> Result<Json<AuthTokens>, AppError> {
    let tokens = service::refresh(&state.jwt_secret, dto)?;
    Ok(Json(tokens))
}
