mod auth;
mod config;
mod devices;
mod error;
mod notifications;
mod reports;
mod ruleset;
mod scans;
mod state;
mod threat_intel;

use axum::Router;
use ed25519_dalek::SigningKey;
use redis::aio::ConnectionManager;
use sqlx::postgres::PgPoolOptions;
use tower_http::{cors::CorsLayer, trace::TraceLayer};

use config::Config;
use state::AppState;

fn load_or_generate_signing_key(seed_hex: Option<&str>) -> SigningKey {
    match seed_hex {
        Some(seed_hex) => {
            let seed_bytes: [u8; 32] = hex::decode(seed_hex)
                .expect("RULESET_SIGNING_SEED must be hex-encoded")
                .try_into()
                .expect("RULESET_SIGNING_SEED must decode to exactly 32 bytes");
            SigningKey::from_bytes(&seed_bytes)
        }
        None => {
            tracing::warn!(
                "RULESET_SIGNING_SEED not set; generating an ephemeral ruleset signing key. \
                 Signatures will not survive a restart — set RULESET_SIGNING_SEED in production."
            );
            SigningKey::generate(&mut rand::rngs::OsRng)
        }
    }
}

#[tokio::main]
async fn main() {
    dotenvy::dotenv().ok();
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();

    let cfg = Config::from_env();

    let db = PgPoolOptions::new()
        .max_connections(10)
        .connect(&cfg.database_url)
        .await
        .expect("failed to connect to database");

    sqlx::migrate!("./migrations")
        .run(&db)
        .await
        .expect("failed to run migrations");

    let redis_client = redis::Client::open(cfg.redis_url.clone()).expect("invalid redis url");
    let redis = ConnectionManager::new(redis_client)
        .await
        .expect("failed to connect to redis");

    let ruleset_signing_key =
        load_or_generate_signing_key(cfg.ruleset_signing_seed.as_deref());

    let state = AppState {
        db,
        redis,
        jwt_secret: cfg.jwt_secret.into(),
        ruleset_signing_key: ruleset_signing_key.into(),
    };

    let api = Router::new()
        .merge(auth::router())
        .merge(devices::router())
        .merge(scans::router())
        .merge(reports::router())
        .merge(threat_intel::router())
        .merge(notifications::router())
        .merge(ruleset::router());

    let app = Router::new()
        .nest("/v1", api)
        .layer(TraceLayer::new_for_http())
        .layer(CorsLayer::permissive())
        .with_state(state);

    let listener = tokio::net::TcpListener::bind(("0.0.0.0", cfg.port))
        .await
        .expect("failed to bind port");

    tracing::info!("listening on {}", listener.local_addr().unwrap());

    axum::serve(listener, app).await.expect("server error");
}
