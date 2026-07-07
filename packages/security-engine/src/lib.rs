pub mod checks;
pub mod scoring;

pub use checks::{Category, CheckFinding, Severity};
pub use scoring::{Ruleset, ScanResult, ScoreBand};

uniffi::setup_scaffolding!();

/// Entry point called from the Kotlin/Swift bridge once native modules have
/// collected raw OS facts and turned them into `CheckFinding`s.
#[uniffi::export]
pub fn evaluate_scan(findings: Vec<CheckFinding>, ruleset: Ruleset) -> ScanResult {
    scoring::evaluate(findings, &ruleset)
}

#[uniffi::export]
pub fn default_ruleset() -> Ruleset {
    Ruleset::default_ruleset()
}
