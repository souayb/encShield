use redis::AsyncCommands;
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::error::{AppError, AppResult};
use crate::state::AppState;

use super::dto::{ThreatIntelCheckDto, ThreatIntelVerdict};

fn cache_ttl_seconds(indicator_type: &str) -> u64 {
    match indicator_type {
        "ip" => 6 * 60 * 60,
        _ => 24 * 60 * 60,
    }
}

pub async fn check(
    state: &AppState,
    dto: ThreatIntelCheckDto,
    user_id: Uuid,
) -> AppResult<ThreatIntelVerdict> {
    if dto.indicator_type != "ip" && dto.indicator_type != "domain" {
        return Err(AppError::Validation("type must be ip or domain".into()));
    }
    if !dto.consent {
        return Err(AppError::ConsentRequired);
    }

    let indicator_hash = format!("{:x}", Sha256::digest(dto.value.as_bytes()));
    let cache_key = format!("threat-intel:{}:{}", dto.indicator_type, indicator_hash);

    let mut redis = state.redis.clone();
    if let Some(cached) = redis.get::<_, Option<String>>(&cache_key).await? {
        let verdict: ThreatIntelVerdict = serde_json::from_str(&cached)
            .map_err(|e| AppError::NotImplemented(format!("corrupt cache entry: {e}")))?;
        return Ok(verdict);
    }

    let result = query_provider(&dto).await?;

    let serialized = serde_json::to_string(&result)
        .map_err(|e| AppError::NotImplemented(format!("failed to serialize verdict: {e}")))?;
    redis
        .set_ex::<_, _, ()>(&cache_key, serialized, cache_ttl_seconds(&dto.indicator_type))
        .await?;

    sqlx::query(
        r#"
        INSERT INTO threat_intel_queries (user_id, indicator_type, indicator_hash, verdict, provider)
        VALUES ($1, $2, $3, $4, $5)
        "#,
    )
    .bind(user_id)
    .bind(&dto.indicator_type)
    .bind(&indicator_hash)
    .bind(&result.verdict)
    .bind(&result.provider)
    .execute(&state.db)
    .await?;

    Ok(result)
}

async fn query_provider(_dto: &ThreatIntelCheckDto) -> AppResult<ThreatIntelVerdict> {
    Err(AppError::NotImplemented(
        "call configured reputation provider(s)".into(),
    ))
}
