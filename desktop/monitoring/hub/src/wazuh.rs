use std::{
    env, fs,
    time::{Duration, Instant},
};

use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    Json,
};
use reqwest::{Client, RequestBuilder, Url};
use serde::Deserialize;
use serde_json::{json, Value};
use tokio::sync::Mutex;

use crate::{unix_now, ApiError, ApiResult, AppState};

mod detail;
pub(super) use detail::security_detail;

struct Service {
    address: Url,
    username: String,
    password: String,
    http: Client,
}

impl Service {
    fn from_env(prefix: &str) -> anyhow::Result<Option<Self>> {
        let read = |suffix| {
            env::var(format!("{prefix}_{suffix}"))
                .ok()
                .filter(|value| !value.is_empty())
        };
        let Some(raw) = read("URL") else {
            return Ok(None);
        };
        let address = Url::parse(&raw).map_err(|_| anyhow::anyhow!("Invalid {prefix}_URL"))?;
        anyhow::ensure!(
            address.scheme() == "https"
                && address.host().is_some()
                && address.path() == "/"
                && address.username().is_empty()
                && address.password().is_none()
                && address.query().is_none()
                && address.fragment().is_none(),
            "{prefix}_URL must be an HTTPS service origin without credentials"
        );
        let username =
            read("USERNAME").ok_or_else(|| anyhow::anyhow!("Missing {prefix}_USERNAME"))?;
        let password =
            read("PASSWORD").ok_or_else(|| anyhow::anyhow!("Missing {prefix}_PASSWORD"))?;
        let mut http = Client::builder()
            .https_only(true)
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(7));
        if let Some(path) = read("CA_FILE") {
            let certificates = reqwest::Certificate::from_pem_bundle(&fs::read(path)?)?;
            anyhow::ensure!(
                !certificates.is_empty(),
                "{prefix}_CA_FILE contains no certificates"
            );
            for certificate in certificates {
                http = http.add_root_certificate(certificate);
            }
        }
        Ok(Some(Self {
            address,
            username,
            password,
            http: http.build()?,
        }))
    }

    fn url(&self, path: &str) -> Url {
        self.address
            .join(path)
            .expect("Wazuh routes are fixed or use a numeric ID")
    }
}

pub(super) struct Wazuh {
    manager: Service,
    indexer: Option<Service>,
    token: Mutex<Option<(Instant, String)>>,
}

impl Wazuh {
    pub(super) fn from_env() -> anyhow::Result<Option<Self>> {
        let Some(manager) = Service::from_env("WAZUH_MANAGER")? else {
            return Ok(None);
        };
        Ok(Some(Self {
            manager,
            indexer: Service::from_env("WAZUH_INDEXER")?,
            token: Mutex::new(None),
        }))
    }

    async fn token(&self, expired: Option<&str>) -> Result<String, StatusCode> {
        let mut cached = self.token.lock().await;
        if let Some((fetched, token)) = &*cached {
            if fetched.elapsed() < Duration::from_secs(600) && expired != Some(token.as_str()) {
                return Ok(token.clone());
            }
        }
        let response = fetch_json(
            self.manager
                .http
                .post(self.manager.url("/security/user/authenticate"))
                .timeout(Duration::from_secs(30))
                .basic_auth(&self.manager.username, Some(&self.manager.password)),
        )
        .await?;
        let token = response
            .pointer("/data/token")
            .and_then(Value::as_str)
            .filter(|token| !token.is_empty())
            .ok_or(StatusCode::BAD_GATEWAY)?
            .to_owned();
        *cached = Some((Instant::now(), token.clone()));
        Ok(token)
    }

    async fn manager_get(&self, path: &str, params: &[(&str, &str)]) -> Result<Value, StatusCode> {
        let token = self.token(None).await?;
        let request = |token: &str| {
            self.manager
                .http
                .get(self.manager.url(path))
                .bearer_auth(token)
                .query(params)
        };
        let result = match fetch_json(request(&token)).await {
            Err(StatusCode::UNAUTHORIZED) => {
                fetch_json(request(&self.token(Some(&token)).await?)).await
            }
            result => result,
        }?;
        if result["error"] != 0 {
            return Err(StatusCode::BAD_GATEWAY);
        }
        result.get("data").cloned().ok_or(StatusCode::BAD_GATEWAY)
    }
}

async fn fetch_json(request: RequestBuilder) -> Result<Value, StatusCode> {
    const MAX_BYTES: usize = 2 * 1024 * 1024;
    let mut response = request.send().await.map_err(|_| StatusCode::BAD_GATEWAY)?;
    if !response.status().is_success() {
        return Err(response.status());
    }
    let mut body = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| StatusCode::BAD_GATEWAY)?
    {
        if chunk.len() > MAX_BYTES - body.len() {
            return Err(StatusCode::BAD_GATEWAY);
        }
        body.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&body).map_err(|_| StatusCode::BAD_GATEWAY)
}

#[derive(Deserialize)]
pub(super) struct SecurityParams {
    minutes: Option<u32>,
    end: Option<u64>,
}

const ALERTS_INDEX: &str = "/wazuh-alerts-*/_search";
const VULNERABILITIES_INDEX: &str = "/wazuh-states-vulnerabilities-*/_search";
const PAGE_SIZE: u32 = 50;
const MAX_OFFSET: u32 = 10_000 - PAGE_SIZE;
const LEVELS: [(&str, Option<u8>, Option<u8>); 4] = [
    ("critical", Some(12), None),
    ("high", Some(10), Some(12)),
    ("medium", Some(7), Some(10)),
    ("low", None, Some(7)),
];

fn security_range(minutes: Option<u32>, end: Option<u64>) -> Result<(u64, u64), ApiError> {
    let now = unix_now() as u64;
    let end = end.unwrap_or(now).min(now);
    let duration = u64::from(minutes.unwrap_or(60).clamp(5, 1440)) * 60;
    let start = end
        .checked_sub(duration)
        .ok_or_else(|| ApiError::bad("Invalid Wazuh alert time range"))?;
    Ok((start, end))
}

fn agent_id(agent: &Value) -> Option<&str> {
    agent.get("id").and_then(Value::as_str).filter(|id| {
        (3..=12).contains(&id.len())
            && id.bytes().all(|byte| byte.is_ascii_digit())
            && id.bytes().any(|byte| byte != b'0')
    })
}

fn agent_label_is_valid(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_.:-".contains(&byte))
}

fn items(result: &Value) -> Result<&Vec<Value>, StatusCode> {
    result["affected_items"]
        .as_array()
        .ok_or(StatusCode::BAD_GATEWAY)
}

fn manager_list(response: Value) -> Result<Value, StatusCode> {
    let total = response
        .get("total_affected_items")
        .and_then(Value::as_u64)
        .ok_or(StatusCode::BAD_GATEWAY)?;
    Ok(json!({ "total": total, "items": items(&response)? }))
}

fn report_section(
    result: Result<Value, StatusCode>,
    name: &'static str,
    unavailable: &mut Vec<&'static str>,
) -> Value {
    match result {
        Ok(value) => value,
        Err(code) => {
            tracing::warn!(%code, section = name, "Wazuh data is unavailable");
            unavailable.push(name);
            Value::Null
        }
    }
}

struct IndexResponse {
    total: u64,
    items: Vec<Value>,
    aggregations: Value,
}

impl IndexResponse {
    fn list(self) -> Value {
        json!({"total": self.total, "items": self.items})
    }
}

async fn index_search(
    indexer: &Service,
    index: &str,
    query: Value,
) -> Result<IndexResponse, StatusCode> {
    let mut response = fetch_json(
        indexer
            .http
            .post(indexer.url(index))
            .basic_auth(&indexer.username, Some(&indexer.password))
            .query(&[("allow_no_indices", "true"), ("ignore_unavailable", "true")])
            .json(&query),
    )
    .await?;
    if response["timed_out"] == true
        || response
            .pointer("/_shards/failed")
            .and_then(Value::as_u64)
            .unwrap_or(0)
            > 0
    {
        return Err(StatusCode::BAD_GATEWAY);
    }
    let total = response
        .pointer("/hits/total/value")
        .and_then(Value::as_u64)
        .ok_or(StatusCode::BAD_GATEWAY)?;
    let hits = response
        .pointer("/hits/hits")
        .and_then(Value::as_array)
        .ok_or(StatusCode::BAD_GATEWAY)?;
    let items = hits
        .iter()
        .filter_map(|hit| hit.get("_source").cloned())
        .collect();
    let aggregations = response["aggregations"].take();
    Ok(IndexResponse {
        total,
        items,
        aggregations,
    })
}

fn alert_query(id: &str, start: u64, end: u64, file_integrity: bool) -> Value {
    let mut query = json!({
        "size": 60, "track_total_hits": true,
        "sort": [{ "timestamp": { "order": "desc", "unmapped_type": "date" } }],
        "_source": ["timestamp", "rule.id", "rule.level", "rule.description", "rule.groups", "rule.mitre.id", "syscheck.path"],
        "query": { "bool": { "filter": [
            { "term": { "agent.id": id } },
            { "range": { "timestamp": { "gte": start * 1000, "lte": end * 1000, "format": "epoch_millis" } } }
        ] } }
    });
    if file_integrity {
        query["query"]["bool"]["filter"]
            .as_array_mut()
            .expect("alert filter array")
            .push(json!({ "term": { "rule.groups": "syscheck" } }));
    }
    query
}

fn vulnerability_query(id: &str) -> Value {
    json!({
        "size": 60, "track_total_hits": true,
        "sort": [{ "vulnerability.score.base": { "order": "desc", "unmapped_type": "float" } },
            { "vulnerability.id": { "unmapped_type": "keyword" } }, { "package.name": { "unmapped_type": "keyword" } },
            { "package.version": { "unmapped_type": "keyword" } }],
        "_source": ["vulnerability.id", "vulnerability.severity", "vulnerability.score.base",
            "package.name", "package.version"],
        "query": { "bool": { "filter": [{ "term": { "agent.id": id } }] } }
    })
}

fn level_filter(lower: Option<u8>, upper: Option<u8>) -> Value {
    let mut range = serde_json::Map::new();
    if let Some(lower) = lower {
        range.insert("gte".into(), json!(lower));
    }
    if let Some(upper) = upper {
        range.insert("lt".into(), json!(upper));
    }
    json!({ "range": { "rule.level": range } })
}

fn vulnerability_severity(name: &str) -> Value {
    json!({ "term": { "vulnerability.severity": { "value": name, "case_insensitive": true } } })
}

fn severity_counts(buckets: &Value) -> serde_json::Map<String, Value> {
    LEVELS
        .into_iter()
        .map(|(name, ..)| {
            (
                name.into(),
                json!(buckets[name]["doc_count"].as_u64().unwrap_or(0)),
            )
        })
        .collect()
}

fn overview_query(id: &str, start: u64, end: u64) -> Value {
    let mut query = alert_query(id, start, end, false);
    let interval = (end - start).div_ceil(24).max(60);
    let filters: serde_json::Map<_, _> = LEVELS
        .into_iter()
        .map(|(severity, min, max)| (severity.into(), level_filter(min, max)))
        .collect();
    let severity = json!({ "filters": { "filters": filters } });
    query["aggs"] = json!({
        "severity": severity,
        "timeline": {
            "date_histogram": { "field": "timestamp", "fixed_interval": format!("{interval}s"), "min_doc_count": 0,
                "extended_bounds": { "min": start * 1000, "max": end * 1000 } },
            "aggs": { "severity": severity }
        },
        "rules": { "terms": { "field": "rule.id", "size": 5 }, "aggs": {
            "example": { "top_hits": { "size":1, "_source":["rule.description"] } }
        } },
        "techniques": { "terms": { "field":"rule.mitre.id", "size":5 } }
    });
    query
}

fn security_overview(aggregations: &Value, start: u64, end: u64) -> Value {
    let buckets = |name: &str| {
        aggregations[name]["buckets"]
            .as_array()
            .into_iter()
            .flatten()
    };
    let timeline: Vec<_> = buckets("timeline").filter_map(|bucket| {
            Some(json!({ "at": bucket["key"].as_u64()? / 1000, "counts": severity_counts(&bucket["severity"]["buckets"]) }))
    }).collect();
    let rules: Vec<_> = buckets("rules").map(|bucket| json!({
        "id": bucket["key"], "count": bucket["doc_count"],
        "name": bucket.pointer("/example/hits/hits/0/_source/rule/description").unwrap_or(&bucket["key"]),
    })).collect();
    let techniques: Vec<_> = buckets("techniques")
        .map(|bucket| json!({ "id": bucket["key"], "count": bucket["doc_count"] }))
        .collect();
    json!({"start": start, "end": end, "counts": severity_counts(&aggregations["severity"]["buckets"]), "timeline": timeline, "rules": rules, "techniques": techniques})
}

async fn indexed_security(
    indexer: Option<&Service>,
    id: &str,
    start: u64,
    end: u64,
) -> [Result<Value, StatusCode>; 4] {
    let Some(indexer) = indexer else {
        return std::array::from_fn(|_| Ok(Value::Null));
    };
    let mut vulnerability_inventory = vulnerability_query(id);
    let vulnerability_filters: serde_json::Map<_, _> = LEVELS
        .into_iter()
        .map(|(name, ..)| (name.into(), vulnerability_severity(name)))
        .collect();
    vulnerability_inventory["aggs"] =
        json!({ "severity": { "filters": { "filters": vulnerability_filters } } });
    let (alerts, file_integrity, vulnerabilities) = tokio::join!(
        index_search(indexer, ALERTS_INDEX, overview_query(id, start, end)),
        index_search(indexer, ALERTS_INDEX, alert_query(id, start, end, true)),
        index_search(indexer, VULNERABILITIES_INDEX, vulnerability_inventory),
    );
    let overview = match &alerts {
        Ok(response) => Ok(security_overview(&response.aggregations, start, end)),
        Err(_) => Ok(Value::Null),
    };
    [
        alerts.map(IndexResponse::list),
        file_integrity.map(IndexResponse::list),
        vulnerabilities.map(|response| {
            json!({"total":response.total, "items":response.items,
            "severity":severity_counts(&response.aggregations["severity"]["buckets"])})
        }),
        overview,
    ]
}

async fn enrolled_agent(wazuh: &Wazuh, name: &str) -> Result<Option<Value>, ApiError> {
    if !agent_label_is_valid(name) {
        return Err(ApiError::bad(
            "Invalid Wazuh agent name in the Fleet Monitor inventory",
        ));
    }
    let filter = format!("name={name}");
    let response = wazuh
        .manager_get(
            "/agents",
            &[
                ("q", &filter),
                ("limit", "2"),
                (
                    "select",
                    "id,name,status,lastKeepAlive,version,os.name,os.version",
                ),
            ],
        )
        .await
        .map_err(|code| ApiError::upstream(format!("Wazuh Manager returned HTTP {code}")))?;
    let mut matches = items(&response)
        .map_err(ApiError::upstream)?
        .iter()
        .filter(|agent| agent["name"] == name);
    let agent = matches.next();
    if matches.next().is_some() {
        return Err(ApiError::bad(
            "The Wazuh agent name must identify exactly one agent",
        ));
    }
    Ok(agent.cloned())
}

fn endpoint_id(agent: &Value) -> Result<&str, ApiError> {
    agent_id(agent).ok_or_else(|| ApiError::bad("Expected an enrolled Wazuh endpoint"))
}

pub(super) async fn security(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Query(params): Query<SecurityParams>,
) -> ApiResult<Value> {
    let server = state.server(&id).ok_or_else(ApiError::missing)?;
    let wazuh = match &state.wazuh {
        Some(wazuh) => wazuh,
        None => return Ok(Json(json!({ "status":"disabled" }))),
    };
    let name = server.wazuh_agent_name.as_deref().unwrap_or(&server.id);
    let (start, end) = security_range(params.minutes, params.end)?;
    let Some(agent) = enrolled_agent(wazuh, name).await? else {
        return Ok(Json(json!({ "status":"unregistered", "agentName": name })));
    };
    let agent_id = endpoint_id(&agent)?;
    let package_path = format!("/syscollector/{agent_id}/packages");
    let sca_path = format!("/sca/{agent_id}");
    let (packages, policies, [alerts, file_integrity, vulnerabilities, overview]) = tokio::join!(
        wazuh.manager_get(
            &package_path,
            &[
                ("limit", "60"),
                ("select", "name,version,architecture"),
                ("sort", "+name")
            ]
        ),
        wazuh.manager_get(&sca_path, &[("limit", "20")]),
        indexed_security(wazuh.indexer.as_ref(), agent_id, start, end),
    );
    let mut unavailable = Vec::new();
    let packages = report_section(
        packages.and_then(manager_list),
        "Software inventory",
        &mut unavailable,
    );
    let policies = report_section(
        policies.and_then(manager_list),
        "Configuration assessment",
        &mut unavailable,
    );
    let alerts = report_section(alerts, "Security alerts", &mut unavailable);
    let file_integrity = report_section(file_integrity, "File integrity", &mut unavailable);
    let vulnerabilities = report_section(vulnerabilities, "Vulnerabilities", &mut unavailable);
    let overview = report_section(overview, "Security overview", &mut unavailable);
    Ok(Json(json!({
        "status":"enrolled", "agent": agent, "packages":packages, "policies":policies,
        "alerts": alerts, "fileIntegrity": file_integrity, "vulnerabilities": vulnerabilities, "overview":overview, "unavailable":unavailable,
        "indexerConfigured":wazuh.indexer.is_some(),
    })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_enrolled_endpoint_ids_and_literal_agent_labels_are_accepted() {
        assert_eq!(agent_id(&json!({ "id":"004" })), Some("004"));
        for id in ["000", "01", "../007", "00/"] {
            assert_eq!(agent_id(&json!({ "id":id })), None);
        }
        assert!(agent_label_is_valid("Linux-node_01.example"));
        assert!(!agent_label_is_valid("node;status=active"));
    }

    #[test]
    fn searches_only_include_rows_for_the_resolved_agent() {
        let query = alert_query("012", 1700000000, 1700000900, true);
        assert_eq!(
            query["query"]["bool"]["filter"][0]["term"]["agent.id"],
            "012"
        );
        assert_eq!(
            query["query"]["bool"]["filter"][1]["range"]["timestamp"]["gte"],
            1700000000000u64
        );
        assert_eq!(
            query["query"]["bool"]["filter"][1]["range"]["timestamp"]["lte"],
            1700000900000u64
        );
        assert_eq!(
            query["query"]["bool"]["filter"][2]["term"]["rule.groups"],
            "syscheck"
        );
        assert_eq!(
            vulnerability_query("012")["query"]["bool"]["filter"][0]["term"]["agent.id"],
            "012"
        );
    }

    #[test]
    fn overview_normalizes_index_totals_and_timestamps() {
        let query = overview_query("012", 1_700_000_000, 1_700_000_900);
        assert_eq!(
            query["aggs"]["timeline"]["date_histogram"]["fixed_interval"],
            "60s"
        );
        assert_eq!(
            query["aggs"]["severity"]["filters"]["filters"]["critical"],
            json!({"range": {"rule.level": {"gte": 12}}})
        );
        let overview = security_overview(
            &json!({
                "severity": {"buckets": {"high": {"doc_count": 7}}},
                "timeline": {"buckets": [{"key": 1_700_000_000_000_u64,
                    "severity": {"buckets": {"high": {"doc_count": 3}}}}]},
                "rules": {"buckets": [{"key": "554", "doc_count": 3}]},
            }),
            1_700_000_000,
            1_700_000_900,
        );
        assert_eq!(
            overview["counts"],
            json!({"critical":0,"high":7,"medium":0,"low":0})
        );
        assert_eq!(overview["timeline"][0]["at"], 1_700_000_000_u64);
        assert_eq!(overview["timeline"][0]["counts"]["high"], 3);
        assert_eq!(overview["rules"][0]["name"], "554");
    }
}
