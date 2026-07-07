use serde::{Deserialize, Serialize};

#[derive(Debug, Deserialize)]
pub struct ThreatIntelCheckDto {
    #[serde(rename = "type")]
    pub indicator_type: String,
    pub value: String,
    pub consent: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ThreatIntelVerdict {
    pub verdict: String,
    pub provider: String,
    pub cached_at: String,
}
