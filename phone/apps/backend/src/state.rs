use std::sync::Arc;

use ed25519_dalek::SigningKey;
use redis::aio::ConnectionManager;
use sqlx::PgPool;

#[derive(Clone)]
pub struct AppState {
    pub db: PgPool,
    pub redis: ConnectionManager,
    pub jwt_secret: Arc<str>,
    pub ruleset_signing_key: Arc<SigningKey>,
}
