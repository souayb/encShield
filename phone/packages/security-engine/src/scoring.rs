use std::collections::HashMap;

use serde::{Deserialize, Serialize};

use crate::checks::{Category, CheckFinding};

#[derive(uniffi::Record, Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScoreBand {
    pub band: String,
    pub min_score: u32,
}

/// Server-distributed, signature-verified scoring configuration. Versioned so
/// a `ScanResult` can always be traced back to the exact weights that produced it.
#[derive(uniffi::Record, Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Ruleset {
    pub version: String,
    pub category_weights: HashMap<String, f64>,
    pub score_bands: Vec<ScoreBand>,
}

impl Ruleset {
    pub fn default_ruleset() -> Self {
        let mut category_weights = HashMap::new();
        category_weights.insert("Device".to_string(), 0.35);
        category_weights.insert("Network".to_string(), 0.30);
        category_weights.insert("Apps".to_string(), 0.20);
        category_weights.insert("Privacy".to_string(), 0.15);

        Ruleset {
            version: "dev-local".to_string(),
            category_weights,
            score_bands: vec![
                ScoreBand { band: "excellent".to_string(), min_score: 90 },
                ScoreBand { band: "good".to_string(), min_score: 75 },
                ScoreBand { band: "needs_attention".to_string(), min_score: 50 },
                ScoreBand { band: "high_risk".to_string(), min_score: 0 },
            ],
        }
    }
}

#[derive(uniffi::Record, Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanResult {
    pub overall_score: u32,
    pub score_band: String,
    pub category_scores: HashMap<String, u32>,
    pub findings: Vec<CheckFinding>,
    pub ruleset_version: String,
}

fn category_key(category: Category) -> &'static str {
    match category {
        Category::Device => "Device",
        Category::Network => "Network",
        Category::Apps => "Apps",
        Category::Privacy => "Privacy",
    }
}

/// Scores each category by starting at 100 and subtracting a severity-weighted
/// penalty per failed check, then combines category scores into an overall
/// score using the ruleset's category weights.
pub fn evaluate(findings: Vec<CheckFinding>, ruleset: &Ruleset) -> ScanResult {
    let mut category_totals: HashMap<&'static str, f64> = HashMap::new();

    for category in [Category::Device, Category::Network, Category::Apps, Category::Privacy] {
        category_totals.insert(category_key(category), 100.0);
    }

    for finding in &findings {
        if finding.passed {
            continue;
        }
        let key = category_key(finding.category);
        let entry = category_totals.entry(key).or_insert(100.0);
        *entry -= finding.severity.penalty_weight();
    }

    let mut category_scores: HashMap<String, u32> = HashMap::new();
    let mut weighted_sum = 0.0;
    let mut weight_total = 0.0;

    for (category, score) in &category_totals {
        let clamped = score.clamp(0.0, 100.0);
        category_scores.insert(category.to_string(), clamped.round() as u32);

        let weight = *ruleset.category_weights.get(*category).unwrap_or(&0.0);
        weighted_sum += clamped * weight;
        weight_total += weight;
    }

    let overall_score = if weight_total > 0.0 {
        (weighted_sum / weight_total).round() as u32
    } else {
        0
    };

    let score_band = ruleset
        .score_bands
        .iter()
        .filter(|b| overall_score >= b.min_score)
        .max_by_key(|b| b.min_score)
        .map(|b| b.band.clone())
        .unwrap_or_else(|| "high_risk".to_string());

    ScanResult {
        overall_score,
        score_band,
        category_scores,
        findings,
        ruleset_version: ruleset.version.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checks::Severity;

    fn passing_finding(category: Category) -> CheckFinding {
        CheckFinding {
            id: "test-check".into(),
            category,
            severity: Severity::Info,
            passed: true,
            title: "Test".into(),
            detail: "".into(),
            recommendation: "".into(),
        }
    }

    #[test]
    fn all_checks_passing_yields_perfect_score() {
        let ruleset = Ruleset::default_ruleset();
        let findings = vec![
            passing_finding(Category::Device),
            passing_finding(Category::Network),
            passing_finding(Category::Apps),
            passing_finding(Category::Privacy),
        ];

        let result = evaluate(findings, &ruleset);

        assert_eq!(result.overall_score, 100);
        assert_eq!(result.score_band, "excellent");
    }

    #[test]
    fn critical_failure_drags_category_and_overall_score_down() {
        let ruleset = Ruleset::default_ruleset();
        let mut failing = passing_finding(Category::Device);
        failing.passed = false;
        failing.severity = Severity::Critical;

        let result = evaluate(vec![failing], &ruleset);

        assert_eq!(*result.category_scores.get("Device").unwrap(), 60);
        assert!(result.overall_score < 100);
    }

    #[test]
    fn severity_penalty_clamps_at_zero() {
        let ruleset = Ruleset::default_ruleset();
        let findings: Vec<CheckFinding> = (0..5)
            .map(|i| {
                let mut f = passing_finding(Category::Network);
                f.id = format!("check-{i}");
                f.passed = false;
                f.severity = Severity::Critical;
                f
            })
            .collect();

        let result = evaluate(findings, &ruleset);

        assert_eq!(*result.category_scores.get("Network").unwrap(), 0);
    }
}
