use serde::{Deserialize, Serialize};

#[derive(uniffi::Enum, Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn penalty_weight(self) -> f64 {
        match self {
            Severity::Info => 0.0,
            Severity::Low => 2.0,
            Severity::Medium => 8.0,
            Severity::High => 20.0,
            Severity::Critical => 40.0,
        }
    }
}

#[derive(uniffi::Enum, Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Category {
    Device,
    Network,
    Apps,
    Privacy,
}

/// A single observed fact, already classified by the native (Kotlin/Swift) probe
/// that collected it. The Rust engine does not itself query the OS — it scores
/// and aggregates facts handed to it.
#[derive(uniffi::Record, Debug, Clone, Serialize, Deserialize)]
pub struct CheckFinding {
    pub id: String,
    pub category: Category,
    pub severity: Severity,
    pub passed: bool,
    pub title: String,
    pub detail: String,
    pub recommendation: String,
}
