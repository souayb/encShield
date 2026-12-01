use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use axum::extract::OriginalUri;
use tokio::{net::TcpListener, task::JoinHandle};

use super::*;

#[derive(Default)]
struct Upstream {
    last_sample: AtomicU64,
    metrics_unavailable: AtomicBool,
    journal_unavailable: AtomicBool,
}

struct Fixture {
    upstream: Arc<Upstream>,
    client: reqwest::Client,
    hub: String,
    tasks: [JoinHandle<()>; 2],
}

impl Fixture {
    async fn start() -> Self {
        let upstream = Arc::new(Upstream::default());
        let (backend, backend_task) = serve(
            Router::new()
                .route("/api/v1/query", get(instant))
                .route("/api/v1/query_range", get(range))
                .route("/loki/api/v1/query_range", get(range))
                .with_state(upstream.clone()),
        )
        .await;
        let client = reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();
        let (hub, hub_task) = serve(router(AppState {
            http: client.clone(),
            prometheus: backend.clone(),
            loki: backend,
            tempo: None,
            servers: Arc::new(RwLock::new(vec![Server {
                id: "node".into(),
                name: "Test node".into(),
                group: "Test".into(),
                region: "Lab".into(),
                kind: "local".into(),
                wazuh_agent_name: None,
                ssh_host: None,
            }])),
            enrollment_directory: None,
            alert_configuration: None,
            wazuh: None,
        }))
        .await;
        Self {
            upstream,
            client,
            hub,
            tasks: [backend_task, hub_task],
        }
    }

    async fn get(&self, path: &str) -> Value {
        self.client
            .get(format!("{}{path}", self.hub))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

async fn serve(router: Router) -> (String, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let task = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    (url, task)
}

async fn instant(
    State(upstream): State<Arc<Upstream>>,
    Query(params): Query<HashMap<String, String>>,
) -> Result<Json<Value>, StatusCode> {
    if upstream.metrics_unavailable.load(Ordering::Relaxed) {
        return Err(StatusCode::SERVICE_UNAVAILABLE);
    }
    let now = unix_now();
    let value = if params["query"] == "max by(instance)(timestamp(node_uname_info))" {
        upstream.last_sample.load(Ordering::Relaxed).to_string()
    } else {
        "23.5".into()
    };
    Ok(Json(json!({"status":"success", "data":{"result":[{
        "metric":{"instance":"node"}, "value":[now, value]
    }]}})))
}

#[tokio::test]
async fn keeps_servers_editable_when_metrics_are_unavailable() {
    let fixture = Fixture::start().await;
    fixture
        .upstream
        .metrics_unavailable
        .store(true, Ordering::Relaxed);
    let servers = fixture.get("/api/servers").await;
    assert_eq!(servers[0]["id"], "node");
    assert_eq!(servers[0]["telemetry_available"], false);
    assert!(servers[0]["last_sample"].is_null());
    let config = fixture.get("/api/config?server_id=node").await;
    assert_eq!(config["registeredServer"]["id"], "node");
}

async fn range(
    State(upstream): State<Arc<Upstream>>,
    OriginalUri(uri): OriginalUri,
    Query(params): Query<HashMap<String, String>>,
) -> Result<Json<Value>, StatusCode> {
    let journal = uri.path().starts_with("/loki/");
    let expression = &params["query"];
    assert!(expression.contains(r#"instance="node""#));
    assert_eq!(expression.contains("count_over_time"), journal);
    if journal && upstream.journal_unavailable.load(Ordering::Relaxed) {
        return Err(StatusCode::SERVICE_UNAVAILABLE);
    }
    let time = |param: &str| {
        let raw = &params[param];
        let seconds = if journal {
            raw.strip_suffix("000000000").unwrap()
        } else {
            assert_eq!(params["lookback_delta"], "60s");
            raw.as_str()
        };
        seconds.parse::<u64>().unwrap()
    };
    let start = time("start");
    let end = time("end");
    assert_eq!(params["step"], "15s");
    Ok(Json(json!({"status":"success", "data":{"result":[{
        "metric":{"cpu":"0", "device":"eth0", "mountpoint":"/"},
        "values":[[start, "NaN"], [end, "12.5"]]
    }]}})))
}

#[tokio::test]
async fn server_status_uses_the_real_sample_timestamp_and_recovers() {
    let fixture = Fixture::start().await;
    let now = unix_now() as u64;
    for (sample, online) in [(now - 120, false), (now - 10, true), (now, true)] {
        fixture
            .upstream
            .last_sample
            .store(sample, Ordering::Relaxed);
        let response = fixture.get("/api/servers").await;
        let node = &response[0];
        assert_eq!(node["online"], json!(online));
        assert_eq!(node["last_sample"], json!(sample as f64));
        for metric in [
            "cpu",
            "memory",
            "disk",
            "network_rx",
            "network_tx",
            "uptime_seconds",
        ] {
            assert_eq!(node[metric], json!(online.then_some(23.5)), "{metric}");
        }
    }
}

#[tokio::test]
async fn dashboard_serves_twelve_panels_and_keeps_metrics_when_loki_fails() {
    let fixture = Fixture::start().await;
    let path = "/api/servers/node/dashboard?minutes=15&end=1700000000";
    let dashboard = fixture.get(path).await;
    assert_eq!(dashboard["start"], 1_699_999_100);
    assert_eq!(dashboard["end"], 1_700_000_000);
    assert_eq!(dashboard["step"], 15);
    let panels = dashboard["panels"].as_object().unwrap();
    assert_eq!(panels.len(), 12);
    for key in [
        "cpu",
        "memory",
        "disk",
        "cores",
        "load",
        "mounts",
        "diskIo",
        "traffic",
        "interfaces",
        "packetLoss",
        "firing",
        "journal",
    ] {
        let panel = &panels[key];
        assert_eq!(panel["partial"], false, "{key}");
        assert_eq!(
            panel["series"][0]["points"],
            json!([[1_700_000_000.0, 12.5]]),
            "{key}"
        );
    }
    assert_eq!(panels["cores"]["series"][0]["name"], "Core · 0");
    fixture
        .upstream
        .journal_unavailable
        .store(true, Ordering::Relaxed);
    let degraded = fixture.get(path).await;
    assert_eq!(
        degraded["panels"]["journal"],
        json!({"series":[], "partial":true})
    );
    assert_eq!(degraded["panels"]["cpu"], panels["cpu"]);
}

#[tokio::test]
async fn optional_wazuh_route_respects_the_inventory() {
    let fixture = Fixture::start().await;
    assert_eq!(
        fixture.get("/api/servers/node/security").await,
        json!({ "status":"disabled" })
    );
    let response = fixture
        .client
        .get(format!("{}/api/servers/unknown/security", fixture.hub))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}
