pub struct Config {
    pub port: u16,
    pub database_url: String,
    pub redis_url: String,
    pub jwt_secret: String,
    /// Hex-encoded 32-byte Ed25519 seed used to sign the scoring ruleset served at
    /// `/v1/config/ruleset`. If unset, a fresh key is generated at startup — fine for
    /// local dev, but every restart invalidates signatures clients may have cached.
    pub ruleset_signing_seed: Option<String>,
}

impl Config {
    pub fn from_env() -> Self {
        Self {
            port: std::env::var("PORT")
                .ok()
                .and_then(|p| p.parse().ok())
                .unwrap_or(3000),
            database_url: std::env::var("DATABASE_URL").expect("DATABASE_URL must be set"),
            redis_url: std::env::var("REDIS_URL")
                .unwrap_or_else(|_| "redis://localhost:6379".to_string()),
            jwt_secret: match std::env::var("JWT_SECRET") {
                Ok(s) if !s.is_empty() && s != "change-me" => s,
                _ => {
                    tracing::warn!(
                        "JWT_SECRET is unset or the example value; tokens can be forged. \
                         Set a long random JWT_SECRET in production."
                    );
                    "change-me".to_string()
                }
            },
            ruleset_signing_seed: std::env::var("RULESET_SIGNING_SEED").ok(),
        }
    }
}
