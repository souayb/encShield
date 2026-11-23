use std::collections::BTreeMap;

use axum::{
    extract::{Path, Query, State},
    Json,
};
use serde::{Deserialize, Serialize};
use tokio::task::JoinSet;

use crate::{
    instance_selector, metric_formulas, numeric, unix_now, ApiError, ApiResult, AppState,
    PromResponse,
};

#[derive(Deserialize)]
pub(super) struct DashboardParams {
    minutes: Option<u32>,
    end: Option<u64>,
}

#[derive(Serialize)]
pub(super) struct Dashboard {
    start: u64,
    end: u64,
    step: u64,
    panels: BTreeMap<&'static str, Panel>,
}

#[derive(Default, Serialize)]
struct Panel {
    series: Vec<Series>,
    partial: bool,
}

#[derive(Serialize)]
struct Series {
    name: String,
    points: Vec<(f64, f64)>,
}

struct Target {
    panel: &'static str,
    legend: &'static str,
    label: Option<&'static str>,
    expression: String,
}

fn targets(id: &str) -> Vec<Target> {
    let host = instance_selector(id);
    let [cpu, memory, disk] = metric_formulas(&host);
    let nics = format!(r#"{host},device!~"lo|veth.*|docker.*|br-.*""#);
    let filesystems = format!(
        r#"{host},fstype!~"tmpfs|devtmpfs|overlay|squashfs|ramfs|nsfs",device!~"/dev/loop.*""#
    );
    let disks = format!(r#"{host},device!~"loop.*|ram.*""#);
    let mut items = Vec::new();
    let mut add = |panel, legend, label, expression| {
        items.push(Target {
            panel,
            legend,
            label,
            expression,
        })
    };
    add("cpu", "Host average", None, cpu.replace("[5m]", "[1m]"));
    add("memory", "Used", None, memory);
    add("disk", "Root filesystem", None, disk);
    add(
        "cores",
        "Core",
        Some("cpu"),
        format!(r#"100 * (1 - rate(node_cpu_seconds_total{{{host},mode="idle"}}[1m]))"#),
    );
    for (period, name) in [(1, "1 minute"), (5, "5 minutes"), (15, "15 minutes")] {
        add("load", name, None, format!("node_load{period}{{{host}}}"));
    }
    add(
        "mounts",
        "",
        Some("mountpoint"),
        format!("node_filesystem_avail_bytes{{{filesystems}}}"),
    );
    for (metric, legend) in [("read", "Read"), ("written", "Write")] {
        add(
            "diskIo",
            legend,
            Some("device"),
            format!("rate(node_disk_{metric}_bytes_total{{{disks}}}[1m])"),
        );
    }
    for (direction, legend, errors, drops) in [
        ("receive", "Received", "Receive errors", "Receive drops"),
        ("transmit", "Sent", "Transmit errors", "Transmit drops"),
    ] {
        let bytes = format!("rate(node_network_{direction}_bytes_total{{{nics}}}[1m])");
        add("traffic", legend, None, format!("sum({bytes})"));
        add("interfaces", legend, Some("device"), bytes);
        for (metric, name) in [("errs", errors), ("drop", drops)] {
            add(
                "packetLoss",
                name,
                Some("device"),
                format!("rate(node_network_{direction}_{metric}_total{{{nics}}}[1m])"),
            );
        }
    }
    add(
        "firing",
        "Firing",
        None,
        format!(r#"count(ALERTS{{{host},alertstate="firing"}}) or vector(0)"#),
    );
    add(
        "journal",
        "Entries",
        None,
        format!(r#"sum(count_over_time({{{host},job="journal"}}[1m]))"#),
    );
    items
}

async fn fetch_series(
    state: &AppState,
    target: &Target,
    start: u64,
    end: u64,
    step: u64,
) -> Result<Panel, ApiError> {
    let is_journal = target.panel == "journal";
    let time = |value: u64| {
        if is_journal {
            format!("{value}000000000")
        } else {
            value.to_string()
        }
    };
    let mut params = vec![
        ("query", target.expression.clone()),
        ("start", time(start)),
        ("end", time(end)),
        ("step", format!("{step}s")),
    ];
    let (base, route) = if is_journal {
        (&state.loki, "/loki/api/v1/query_range")
    } else {
        params.push(("lookback_delta", "60s".into()));
        (&state.prometheus, "/api/v1/query_range")
    };
    let json = state.get_json(base, route, &params).await?;
    let response: PromResponse = serde_json::from_value(json).map_err(ApiError::upstream)?;
    if response.status != "success" {
        return Err(ApiError::upstream("Range query failed"));
    }
    let partial = response.data.result.len() > 128;
    let series = response
        .data
        .result
        .into_iter()
        .take(128)
        .filter_map(|series| {
            let point_pairs = series.values?;
            let points: Vec<_> = point_pairs
                .into_iter()
                .filter_map(|(at, value)| numeric(&value).map(|number| (at, number)))
                .collect();
            if points.is_empty() {
                return None;
            }
            let name = match target.label.and_then(|key| series.metric.get(key)) {
                Some(label) if target.legend.is_empty() => label.clone(),
                Some(label) => format!("{} · {label}", target.legend),
                None => target.legend.to_owned(),
            };
            Some(Series { name, points })
        })
        .collect();
    Ok(Panel { series, partial })
}

pub(super) async fn dashboard(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Query(params): Query<DashboardParams>,
) -> ApiResult<Dashboard> {
    if !state.has_server(&id) {
        return Err(ApiError::missing());
    }
    let now = unix_now() as u64;
    let end = params.end.unwrap_or(now).min(now);
    let duration = u64::from(params.minutes.unwrap_or(60).clamp(5, 1440)) * 60;
    let start = end
        .checked_sub(duration)
        .ok_or_else(|| ApiError::bad("Invalid dashboard time range"))?;
    let step = duration.div_ceil(240).max(15);
    let mut panels = BTreeMap::<_, Panel>::new();
    let mut queries = JoinSet::new();
    for target in targets(&id) {
        panels.entry(target.panel).or_default();
        let state = state.clone();
        queries.spawn(async move {
            (
                target.panel,
                fetch_series(&state, &target, start, end, step).await,
            )
        });
    }
    while let Some(result) = queries.join_next().await {
        let (id, result) = result.map_err(ApiError::upstream)?;
        let panel = panels.entry(id).or_default();
        match result {
            Ok(mut result) => {
                panel.series.append(&mut result.series);
                panel.partial |= result.partial;
            }
            Err(_) => panel.partial = true,
        }
    }
    for panel in panels.values_mut() {
        panel.series.sort_by(|a, b| a.name.cmp(&b.name));
    }
    Ok(Json(Dashboard {
        start,
        end,
        step,
        panels,
    }))
}
