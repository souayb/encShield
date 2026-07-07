use axum::{extract::State, routing::get, Json, Router};

use crate::error::AppError;
use crate::state::AppState;

use super::service::{self, SignedRuleset};

pub fn router() -> Router<AppState> {
    Router::new().route("/config/ruleset", get(ruleset))
}

async fn ruleset(State(state): State<AppState>) -> Result<Json<SignedRuleset>, AppError> {
    Ok(Json(service::current_ruleset(&state.ruleset_signing_key)?))
}
