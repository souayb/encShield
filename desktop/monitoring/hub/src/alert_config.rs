use std::path::{Path, PathBuf};
use std::sync::Arc;

use axum::{
    extract::State,
    http::{HeaderMap, StatusCode},
    Json,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::{fs, sync::Mutex};

use crate::{ApiError, ApiResult, AppState};

const HEADER: &str = "# encShield alert configuration ";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Threshold {
    enabled: bool,
    threshold_percent: u8,
    for_minutes: u16,
    severity: Severity,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Severity {
    Info,
    Warning,
    Critical,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Configuration {
    revision: u64,
    cpu: Threshold,
    memory: Threshold,
    disk: Threshold,
}

impl Default for Configuration {
    fn default() -> Self {
        let threshold = |threshold_percent, severity| Threshold {
            enabled: true,
            threshold_percent,
            for_minutes: 5,
            severity,
        };
        Self {
            revision: 0,
            cpu: threshold(85, Severity::Warning),
            memory: threshold(90, Severity::Warning),
            disk: threshold(90, Severity::Critical),
        }
    }
}

impl Configuration {
    fn validate(&self) -> Result<(), &'static str> {
        for rule in [&self.cpu, &self.memory, &self.disk] {
            if !(1..=100).contains(&rule.threshold_percent) {
                return Err("Thresholds must be whole percentages from 1 to 100.");
            }
            if rule.for_minutes > 1440 {
                return Err("Hold time must be from 0 to 1440 minutes.");
            }
        }
        Ok(())
    }

    fn document(&self) -> serde_json::Result<String> {
        let rules = [
            ("HighCPU", "CPU usage", r#"100 * (1 - avg by(instance)(rate(node_cpu_seconds_total{mode="idle"}[5m])))"#, &self.cpu),
            ("HighMemory", "Memory usage", "100 * (1 - node_memory_MemAvailable_bytes / node_memory_MemTotal_bytes)", &self.memory),
            ("DiskAlmostFull", "Root filesystem usage", r#"100 * (1 - node_filesystem_avail_bytes{mountpoint="/",fstype!~"tmpfs|overlay"} / node_filesystem_size_bytes{mountpoint="/",fstype!~"tmpfs|overlay"})"#, &self.disk),
        ].into_iter().filter(|(_, _, _, rule)| rule.enabled).map(|(name, label, expression, rule)| json!({
            "alert": name,
            "expr": format!("{expression} > {}", rule.threshold_percent),
            "for": format!("{}m", rule.for_minutes),
            "labels": {"severity": rule.severity},
            "annotations": {"summary": format!("{label} above {}%", rule.threshold_percent)},
        })).collect::<Vec<_>>();
        Ok(format!(
            "{HEADER}{}\n{}\n",
            serde_json::to_string(self)?,
            serde_json::to_string_pretty(
                &json!({"groups": [{"name": "fleet-health", "rules": rules}]})
            )?,
        ))
    }
}

#[derive(Clone)]
pub struct ManagedAlerts {
    path: PathBuf,
    configuration: Arc<Mutex<Configuration>>,
}

impl ManagedAlerts {
    pub async fn open(path: PathBuf) -> anyhow::Result<Self> {
        let configuration: Configuration = match fs::read_to_string(&path).await {
            Ok(text) => {
                let settings = text
                    .lines()
                    .next()
                    .and_then(|line| line.strip_prefix(HEADER))
                    .ok_or_else(|| anyhow::anyhow!("Invalid managed alert configuration header"))?;
                serde_json::from_str(settings)?
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                let initial = Configuration::default();
                write_rules(&path, &initial).await?;
                initial
            }
            Err(error) => return Err(error.into()),
        };
        configuration.validate().map_err(anyhow::Error::msg)?;
        Ok(Self {
            path,
            configuration: Arc::new(Mutex::new(configuration)),
        })
    }
}

async fn write_rules(path: &Path, configuration: &Configuration) -> anyhow::Result<()> {
    // Keep settings and generated rules together in one atomic replacement.
    let temporary = path.with_extension("tmp");
    fs::write(&temporary, configuration.document()?).await?;
    if let Err(error) = fs::rename(&temporary, path).await {
        let _ = fs::remove_file(&temporary).await;
        return Err(error.into());
    }
    Ok(())
}

pub async fn read(State(state): State<AppState>) -> Json<Value> {
    let Some(managed) = state.alert_configuration else {
        return Json(json!({"editable": false}));
    };
    Json(json!({"editable": true, "configuration": &*managed.configuration.lock().await}))
}

pub async fn save(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(mut update): Json<Configuration>,
) -> ApiResult<Configuration> {
    if headers
        .get("x-fleet-request")
        .and_then(|header| header.to_str().ok())
        != Some("1")
        || headers.contains_key("origin")
    {
        return Err(ApiError {
            code: StatusCode::FORBIDDEN,
            message: "Use the local EncShield app to change alert rules.".into(),
        });
    }
    let managed = state.alert_configuration.ok_or_else(|| ApiError {
        code: StatusCode::CONFLICT,
        message: "This hub uses file-managed alert rules.".into(),
    })?;
    update.validate().map_err(ApiError::bad)?;
    let mut existing = managed.configuration.lock().await;
    if update.revision != existing.revision {
        return Err(ApiError {
            code: StatusCode::CONFLICT,
            message: "Alert rules changed in another window. Reload the settings before saving."
                .into(),
        });
    }
    if update == *existing {
        return Ok(Json(update));
    }
    update.revision += 1;
    write_rules(&managed.path, &update).await.map_err(|error| {
        tracing::error!(%error, "Could not save Fleet alert configuration");
        ApiError {
            code: StatusCode::INTERNAL_SERVER_ERROR,
            message: "Could not save the alert rules on the hub.".into(),
        }
    })?;
    *existing = update.clone();
    Ok(Json(update))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_enabled_rules_and_checks_bounds() {
        let mut configuration = Configuration::default();
        configuration.cpu.threshold_percent = 95;
        configuration.cpu.severity = Severity::Info;
        configuration.disk.enabled = false;
        let doc = configuration.document().unwrap();
        let (metadata, rules) = doc.split_once('\n').unwrap();
        assert_eq!(
            serde_json::from_str::<Configuration>(metadata.strip_prefix(HEADER).unwrap()).unwrap(),
            configuration
        );
        let rules: Value = serde_json::from_str(rules).unwrap();
        let rules = rules["groups"][0]["rules"].as_array().unwrap();
        assert_eq!(rules.len(), 2);
        assert!(rules[0]["expr"].as_str().unwrap().ends_with(" > 95"));
        assert_eq!(rules[0]["labels"]["severity"], "info");
        configuration.cpu.for_minutes = 1441;
        assert!(configuration.validate().is_err());
    }
}
