use argon2::{
    password_hash::{rand_core::OsRng, PasswordHash, PasswordHasher, PasswordVerifier, SaltString},
    Argon2,
};
use chrono::{Duration, Utc};
use jsonwebtoken::{decode, encode, DecodingKey, EncodingKey, Header, Validation};
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use uuid::Uuid;

use crate::error::{AppError, AppResult};

use super::dto::{AuthTokens, LoginDto, RefreshDto, RegisterDto};

const ACCESS_TOKEN_TTL_MINUTES: i64 = 15;
const REFRESH_TOKEN_TTL_DAYS: i64 = 30;

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct Claims {
    pub sub: String,
    pub typ: String,
    pub exp: usize,
}

#[derive(Debug, sqlx::FromRow)]
struct UserRow {
    id: Uuid,
    password_hash: String,
}

pub async fn register(db: &PgPool, jwt_secret: &str, dto: RegisterDto) -> AppResult<AuthTokens> {
    if dto.password.len() < 12 {
        return Err(AppError::Validation(
            "password must be at least 12 characters".into(),
        ));
    }

    let salt = SaltString::generate(&mut OsRng);
    let password_hash = Argon2::default()
        .hash_password(dto.password.as_bytes(), &salt)
        .map_err(|e| AppError::Validation(format!("invalid password: {e}")))?
        .to_string();

    let row: UserRow = sqlx::query_as(
        "INSERT INTO users (email, password_hash) VALUES ($1, $2) RETURNING id, password_hash",
    )
    .bind(&dto.email)
    .bind(&password_hash)
    .fetch_one(db)
    .await
    .map_err(|e| match &e {
        sqlx::Error::Database(db_err) if db_err.is_unique_violation() => {
            AppError::Conflict("an account with this email already exists".into())
        }
        _ => AppError::Database(e),
    })?;

    issue_tokens(&row.id.to_string(), jwt_secret)
}

pub async fn login(db: &PgPool, jwt_secret: &str, dto: LoginDto) -> AppResult<AuthTokens> {
    let row: UserRow = sqlx::query_as("SELECT id, password_hash FROM users WHERE email = $1")
        .bind(&dto.email)
        .fetch_optional(db)
        .await?
        .ok_or(AppError::Unauthorized)?;

    let parsed_hash = PasswordHash::new(&row.password_hash).map_err(|_| AppError::Unauthorized)?;
    Argon2::default()
        .verify_password(dto.password.as_bytes(), &parsed_hash)
        .map_err(|_| AppError::Unauthorized)?;

    issue_tokens(&row.id.to_string(), jwt_secret)
}

pub fn refresh(jwt_secret: &str, dto: RefreshDto) -> AppResult<AuthTokens> {
    let claims = verify_token(&dto.refresh_token, "refresh", jwt_secret)?;
    issue_tokens(&claims.sub, jwt_secret)
}

pub fn issue_tokens(user_id: &str, jwt_secret: &str) -> AppResult<AuthTokens> {
    Ok(AuthTokens {
        access_token: encode_claims(
            user_id,
            "access",
            Duration::minutes(ACCESS_TOKEN_TTL_MINUTES),
            jwt_secret,
        )?,
        refresh_token: encode_claims(
            user_id,
            "refresh",
            Duration::days(REFRESH_TOKEN_TTL_DAYS),
            jwt_secret,
        )?,
    })
}

fn encode_claims(sub: &str, typ: &str, ttl: Duration, secret: &str) -> AppResult<String> {
    let exp = (Utc::now() + ttl).timestamp() as usize;
    let claims = Claims {
        sub: sub.to_string(),
        typ: typ.to_string(),
        exp,
    };
    encode(
        &Header::default(),
        &claims,
        &EncodingKey::from_secret(secret.as_bytes()),
    )
    .map_err(|e| AppError::Validation(format!("failed to issue token: {e}")))
}

pub fn verify_token(token: &str, expected_typ: &str, secret: &str) -> AppResult<Claims> {
    let data = decode::<Claims>(
        token,
        &DecodingKey::from_secret(secret.as_bytes()),
        &Validation::default(),
    )
    .map_err(|_| AppError::Unauthorized)?;

    if data.claims.typ != expected_typ {
        return Err(AppError::Unauthorized);
    }

    Ok(data.claims)
}
