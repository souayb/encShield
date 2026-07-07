use serde::Deserialize;
use serde_json::Value;
use uuid::Uuid;

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SubmitScanDto {
    pub device_id: Uuid,
    pub scan_type: String,
    pub overall_score: i32,
    pub score_band: String,
    pub category_scores: Value,
    pub findings: Value,
    pub raw_ruleset_version: String,
}
