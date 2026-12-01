mod alert_config;
mod dashboard;
mod inventory;
mod wazuh;

use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{Arc, RwLock},
    time::Duration,
};

use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    routing::get,
    Json, Router,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tower_http::trace::TraceLayer;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Server {
    id: String,
    name: String,
    group: String,
    region: String,
    kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    wazuh_agent_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    ssh_host: Option<String>,
}

#[derive(Clone)]
struct AppState {
    http: reqwest::Client,
    prometheus: String,
    loki: String,
    tempo: Option<String>,
    servers: Arc<RwLock<Vec<Server>>>,
    enrollment_directory: Option<std::path::PathBuf>,
    alert_configuration: Option<alert_config::ManagedAlerts>,
    wazuh: Option<Arc<wazuh::Wazuh>>,
}

#[derive(Debug, Serialize)]
struct ServerOverview {
    #[serde(flatten)]
    server: Server,
    online: bool,
    telemetry_available: bool,
    last_sample: Option<f64>,
    cpu: Option<f64>,
    memory: Option<f64>,
    disk: Option<f64>,
    network_rx: Option<f64>,
    network_tx: Option<f64>,
    uptime_seconds: Option<f64>,
}

#[derive(Debug, Serialize)]
struct Point {
    timestamp: f64,
    value: f64,
}

#[derive(Debug, Deserialize)]
struct HistoryParams {
    minutes: Option<u32>,
}

#[derive(Debug, Deserialize)]
struct LogsParams {
    minutes: Option<u32>,
    search: Option<String>,
    limit: Option<u32>,
    end: Option<u64>,
}

#[derive(Debug, Deserialize)]
struct PromResult {
    metric: HashMap<String, String>,
    value: Option<(f64, String)>,
    values: Option<Vec<(f64, String)>>,
}

#[derive(Debug, Deserialize)]
struct PromData {
    result: Vec<PromResult>,
}

#[derive(Debug, Deserialize)]
struct PromResponse {
    status: String,
    data: PromData,
}

#[derive(Debug, Serialize)]
struct LogLine {
    timestamp_ns: String,
    message: String,
    labels: HashMap<String, String>,
}

#[derive(Debug)]
struct ApiError {
    code: StatusCode,
    message: String,
}

type ApiResult<T> = Result<Json<T>, ApiError>;

impl ApiError {
    fn bad(message: &str) -> Self {
        Self {
            code: StatusCode::BAD_REQUEST,
            message: message.into(),
        }
    }
    fn missing() -> Self {
        Self {
            code: StatusCode::NOT_FOUND,
            message: "Unknown server".into(),
        }
    }
    fn upstream(error: impl std::fmt::Display) -> Self {
        tracing::warn!("Upstream monitoring request failed: {error}");
        Self {
            code: StatusCode::BAD_GATEWAY,
            message: format!("Monitoring backend unavailable: {error}"),
        }
    }
}

impl axum::response::IntoResponse for ApiError {
    fn into_response(self) -> axum::response::Response {
        (self.code, Json(json!({"error": self.message}))).into_response()
    }
}

impl AppState {
    fn has_server(&self, id: &str) -> bool {
        self.servers
            .read()
            .expect("inventory lock")
            .iter()
            .any(|s| s.id == id)
    }

    fn server(&self, id: &str) -> Option<Server> {
        self.servers
            .read()
            .expect("inventory lock")
            .iter()
            .find(|server| server.id == id)
            .cloned()
    }

    async fn get_json(
        &self,
        base: &str,
        route: &str,
        query: &[(&str, String)],
    ) -> Result<Value, ApiError> {
        let response = self
            .http
            .get(format!("{base}{route}"))
            .query(query)
            .send()
            .await
            .map_err(ApiError::upstream)?;
        let status = response.status();
        if !status.is_success() {
            return Err(ApiError::upstream(format!(
                "{route} responded with {status}"
            )));
        }
        response.json().await.map_err(ApiError::upstream)
    }

    async fn prom(&self, expression: &str) -> Result<PromResponse, ApiError> {
        let value = self
            .get_json(
                &self.prometheus,
                "/api/v1/query",
                &[("query", expression.to_owned())],
            )
            .await?;
        let response: PromResponse = serde_json::from_value(value).map_err(ApiError::upstream)?;
        if response.status != "success" {
            return Err(ApiError::upstream("Prometheus query failed"));
        }
        Ok(response)
    }

    async fn range(&self, expression: &str, minutes: u32) -> Result<Vec<Point>, ApiError> {
        let end = unix_now();
        let response = self
            .get_json(
                &self.prometheus,
                "/api/v1/query_range",
                &[
                    ("query", expression.to_string()),
                    ("start", (end - (minutes * 60) as f64).to_string()),
                    ("end", end.to_string()),
                    ("step", "30s".to_string()),
                ],
            )
            .await?;
        let parsed: PromResponse = serde_json::from_value(response).map_err(ApiError::upstream)?;
        if parsed.status != "success" {
            return Err(ApiError::upstream("Prometheus range query failed"));
        }
        let values = parsed
            .data
            .result
            .into_iter()
            .next()
            .and_then(|r| r.values)
            .unwrap_or_default();
        Ok(values
            .into_iter()
            .filter_map(|(timestamp, raw)| numeric(&raw).map(|value| Point { timestamp, value }))
            .collect())
    }
}

fn unix_now() -> f64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs_f64()
}
fn numeric(raw: &str) -> Option<f64> {
    raw.parse::<f64>().ok().filter(|v| v.is_finite())
}
fn instance_selector(id: &str) -> String {
    format!(
        "instance={}",
        serde_json::to_string(id).expect("valid instance label")
    )
}
fn series_map(response: Result<PromResponse, ApiError>) -> Result<HashMap<String, f64>, ApiError> {
    Ok(response?
        .data
        .result
        .into_iter()
        .filter_map(|r| {
            let name = r.metric.get("instance")?.clone();
            let value = numeric(&r.value?.1)?;
            Some((name, value))
        })
        .collect())
}
fn metric_formulas(selector: &str) -> [String; 3] {
    [
        format!("100 * (1 - avg(rate(node_cpu_seconds_total{{{selector},mode=\"idle\"}}[5m])))"),
        format!("100 * (1 - node_memory_MemAvailable_bytes{{{selector}}} / node_memory_MemTotal_bytes{{{selector}}})"),
        format!("100 * (1 - node_filesystem_avail_bytes{{{selector},mountpoint=\"/\",fstype!~\"tmpfs|overlay\"}} / node_filesystem_size_bytes{{{selector},mountpoint=\"/\",fstype!~\"tmpfs|overlay\"}})"),
    ]
}

async fn health() -> Json<Value> {
    Json(json!({"status": "ok"}))
}

#[derive(Deserialize)]
struct ConfigParams {
    registration_probe: Option<String>,
    server_id: Option<String>,
}

async fn config(State(state): State<AppState>, Query(params): Query<ConfigParams>) -> Json<Value> {
    let mut config = json!({
        "tracingEnabled": state.tempo.is_some(),
        "enrollmentEnabled": state.enrollment_directory.is_some(),
        "wazuhEnabled": state.wazuh.is_some()
    });
    if let Some(probe) = params.registration_probe {
        let visible = match state.enrollment_directory.as_ref() {
            Some(directory) => inventory::probe_visible(directory, &probe).await,
            None => false,
        };
        config["registrationVisible"] = json!(visible);
    }
    if let Some(id) = params.server_id {
        let servers = state.servers.read().expect("inventory lock");
        config["registeredServer"] = json!(servers.iter().find(|server| server.id == id));
    }
    Json(config)
}

async fn overview(State(state): State<AppState>) -> ApiResult<Vec<ServerOverview>> {
    let (cpu, mem, disk, rx, tx, up, uptime) = tokio::join!(
        state.prom("100 * (1 - avg by(instance)(rate(node_cpu_seconds_total{mode=\"idle\"}[5m])))"),
        state.prom("100 * (1 - node_memory_MemAvailable_bytes / node_memory_MemTotal_bytes)"),
        state.prom("100 * (1 - node_filesystem_avail_bytes{mountpoint=\"/\",fstype!~\"tmpfs|overlay\"} / node_filesystem_size_bytes{mountpoint=\"/\",fstype!~\"tmpfs|overlay\"})"),
        state.prom("sum by(instance)(rate(node_network_receive_bytes_total{device!~\"lo|veth.*|docker.*|br-.*\"}[5m]))"),
        state.prom("sum by(instance)(rate(node_network_transmit_bytes_total{device!~\"lo|veth.*|docker.*|br-.*\"}[5m]))"),
        state.prom("max by(instance)(timestamp(node_uname_info))"),
        state.prom("time() - node_boot_time_seconds"),
    );
    let cpu = series_map(cpu).unwrap_or_default();
    let mem = series_map(mem).unwrap_or_default();
    let disk = series_map(disk).unwrap_or_default();
    let rx = series_map(rx).unwrap_or_default();
    let tx = series_map(tx).unwrap_or_default();
    let up = series_map(up);
    let telemetry_available = up.is_ok();
    let up = up.unwrap_or_default();
    let uptime = series_map(uptime).unwrap_or_default();
    let now = unix_now();
    let servers = state
        .servers
        .read()
        .expect("inventory lock")
        .iter()
        .cloned()
        .map(|server| {
            let key = server.id.as_str();
            let last_sample = up.get(key).copied();
            let online = last_sample.is_some_and(|sample| now - sample <= 60.0);
            ServerOverview {
                online,
                telemetry_available,
                last_sample,
                cpu: online.then(|| cpu.get(key).copied()).flatten(),
                memory: online.then(|| mem.get(key).copied()).flatten(),
                disk: online.then(|| disk.get(key).copied()).flatten(),
                network_rx: online.then(|| rx.get(key).copied()).flatten(),
                network_tx: online.then(|| tx.get(key).copied()).flatten(),
                uptime_seconds: online.then(|| uptime.get(key).copied()).flatten(),
                server,
            }
        })
        .collect();
    Ok(Json(servers))
}

async fn history(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Query(params): Query<HistoryParams>,
) -> ApiResult<Value> {
    if !state.has_server(&id) {
        return Err(ApiError::missing());
    }
    let minutes = params.minutes.unwrap_or(60).clamp(5, 1440);
    let [cpu, mem, disk] = metric_formulas(&instance_selector(&id));
    let (cpu, memory, disk) = tokio::join!(
        state.range(&cpu, minutes),
        state.range(&mem, minutes),
        state.range(&disk, minutes)
    );
    Ok(Json(json!({"cpu": cpu?, "memory": memory?, "disk": disk?})))
}

async fn logs(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Query(params): Query<LogsParams>,
) -> ApiResult<Vec<LogLine>> {
    if !state.has_server(&id) {
        return Err(ApiError::missing());
    }
    let minutes = params.minutes.unwrap_or(60).clamp(5, 1440);
    let limit = params.limit.unwrap_or(100).clamp(1, 500);
    let mut query = format!("{{{}}}", instance_selector(&id));
    if let Some(term) = params.search.filter(|s| !s.is_empty()) {
        if term.len() > 200 {
            return Err(ApiError::bad("Search is limited to 200 characters"));
        }
        query.push_str(&format!(
            " |= {}",
            serde_json::to_string(&term).expect("valid search")
        ));
    }
    let now = params.end.unwrap_or(u64::MAX).min(unix_now() as u64);
    let start = now
        .checked_sub(u64::from(minutes) * 60)
        .ok_or_else(|| ApiError::bad("Invalid journal time range"))?;
    let response = state
        .get_json(
            &state.loki,
            "/loki/api/v1/query_range",
            &[
                ("query", query),
                ("start", format!("{start}000000000")),
                ("end", (now as u128 * 1_000_000_000u128).to_string()),
                ("limit", limit.to_string()),
                ("direction", "BACKWARD".to_string()),
            ],
        )
        .await?;
    let streams = response
        .pointer("/data/result")
        .and_then(Value::as_array)
        .ok_or_else(|| ApiError::upstream("Unexpected Loki response"))?;
    let mut lines: Vec<LogLine> = Vec::new();
    for stream in streams {
        let labels: HashMap<String, String> =
            serde_json::from_value(stream["stream"].clone()).unwrap_or_default();
        if let Some(values) = stream["values"].as_array() {
            for pair in values {
                if let (Some(ts), Some(message)) = (
                    pair.get(0).and_then(Value::as_str),
                    pair.get(1).and_then(Value::as_str),
                ) {
                    lines.push(LogLine {
                        timestamp_ns: ts.into(),
                        message: message.into(),
                        labels: labels.clone(),
                    });
                }
            }
        }
    }
    lines.sort_by(|a, b| b.timestamp_ns.cmp(&a.timestamp_ns));
    lines.truncate(limit as usize);
    Ok(Json(lines))
}

async fn alerts(State(state): State<AppState>) -> ApiResult<Value> {
    let response = state
        .get_json(&state.prometheus, "/api/v1/alerts", &[])
        .await?;
    let alerts = response
        .pointer("/data/alerts")
        .and_then(Value::as_array)
        .ok_or_else(|| ApiError::upstream("Unexpected Prometheus alerts response"))?;
    let filtered: Vec<Value> = alerts
        .iter()
        .filter(|alert| {
            alert
                .pointer("/labels/instance")
                .and_then(Value::as_str)
                .map(|id| state.has_server(id))
                .unwrap_or(false)
        })
        .cloned()
        .collect();
    Ok(Json(json!({"alerts": filtered})))
}

async fn trace_by_id(State(state): State<AppState>, Path(id): Path<String>) -> ApiResult<Value> {
    if id.len() != 32 || !id.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(ApiError::bad(
            "Trace ID must contain 32 hexadecimal characters",
        ));
    }
    let tempo = state
        .tempo
        .as_deref()
        .ok_or_else(|| ApiError::bad("Tempo is not enabled"))?;
    let value = state
        .get_json(tempo, &format!("/api/v2/traces/{id}"), &[])
        .await?;
    Ok(Json(value))
}

fn validate_inventory(servers: &[Server]) -> anyhow::Result<()> {
    use std::collections::HashSet;
    let mut ids = HashSet::new();
    for server in servers {
        if server.id.is_empty()
            || server.id.len() > 64
            || !server
                .id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_.:-".contains(&b))
        {
            anyhow::bail!(
                "Invalid instance ID '{}' (allowed: a-z, 0-9, _, ., :, -)",
                server.id
            );
        }
        if !ids.insert(&server.id) {
            anyhow::bail!("Duplicate server ID: {}", server.id);
        }
    }
    Ok(())
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();
    let path = std::env::var("SERVERS_FILE").unwrap_or_else(|_| "servers.json".into());
    let servers: Vec<Server> = serde_json::from_slice(&tokio::fs::read(path).await?)?;
    validate_inventory(&servers)?;
    let managed = std::env::var_os("FLEET_SERVER_DIRECTORY").map(std::path::PathBuf::from);
    let servers = inventory::start(servers, managed.clone()).await?;
    let alert_configuration = match std::env::var_os("FLEET_MANAGED_RULES_FILE") {
        Some(path) => match alert_config::ManagedAlerts::open(path.into()).await {
            Ok(rules) => Some(rules),
            Err(error) => {
                tracing::error!(%error, "Could not open managed alert configuration");
                None
            }
        },
        None => None,
    };
    let state = AppState {
        http: reqwest::Client::builder()
            .timeout(Duration::from_secs(8))
            .build()?,
        prometheus: std::env::var("PROMETHEUS_URL")
            .unwrap_or_else(|_| "http://127.0.0.1:9090".into())
            .trim_end_matches('/')
            .into(),
        loki: std::env::var("LOKI_URL")
            .unwrap_or_else(|_| "http://127.0.0.1:3100".into())
            .trim_end_matches('/')
            .into(),
        tempo: std::env::var("TEMPO_URL")
            .ok()
            .filter(|x| !x.is_empty())
            .map(|x| x.trim_end_matches('/').into()),
        servers,
        enrollment_directory: managed,
        alert_configuration,
        wazuh: match wazuh::Wazuh::from_env() {
            Ok(wazuh) => wazuh.map(Arc::new),
            Err(error) => {
                tracing::error!(%error, "Wazuh integration configuration is invalid");
                None
            }
        },
    };
    let address: SocketAddr = std::env::var("LISTEN_ADDR")
        .unwrap_or_else(|_| "127.0.0.1:8080".into())
        .parse()?;
    let listener = tokio::net::TcpListener::bind(address).await?;
    tracing::info!(%address, "Fleet Monitor API started");
    axum::serve(listener, router(state)).await?;
    Ok(())
}

fn router(state: AppState) -> Router {
    Router::new()
        .route("/api/health", get(health))
        .route("/api/config", get(config))
        .route("/api/servers", get(overview))
        .route("/api/servers/{id}/history", get(history))
        .route("/api/servers/{id}/dashboard", get(dashboard::dashboard))
        .route("/api/servers/{id}/logs", get(logs))
        .route("/api/servers/{id}/security", get(wazuh::security))
        .route(
            "/api/servers/{id}/security/detail",
            get(wazuh::security_detail),
        )
        .route("/api/alerts", get(alerts))
        .route(
            "/api/alert-configuration",
            get(alert_config::read)
                .put(alert_config::save)
                .layer(axum::extract::DefaultBodyLimit::max(8192)),
        )
        .route("/api/traces/{id}", get(trace_by_id))
        .with_state(state)
        .layer(TraceLayer::new_for_http())
}

#[cfg(test)]
mod tests {
    use super::*;

    mod live;
    #[test]
    fn escapes_label_values() {
        assert_eq!(instance_selector("a-b"), "instance=\"a-b\"");
    }
    #[test]
    fn invalid_numbers_become_missing() {
        assert_eq!(numeric("NaN"), None);
        assert_eq!(numeric("0.42"), Some(0.42));
    }
    #[test]
    fn duplicate_ids_rejected() {
        let entry = Server {
            id: "node".into(),
            name: "Node".into(),
            group: "Home".into(),
            region: "Lab".into(),
            kind: "local".into(),
            wazuh_agent_name: None,
            ssh_host: None,
        };
        assert!(validate_inventory(&[entry.clone(), entry]).is_err());
    }
}
