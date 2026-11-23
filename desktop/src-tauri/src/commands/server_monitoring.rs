use serde::Deserialize;
use serde_json::Value;
use std::{sync::OnceLock, time::Duration};

const MAX_RESPONSE_BYTES: usize = 8 * 1024 * 1024;
static CLIENT: OnceLock<Result<reqwest::Client, reqwest::Error>> = OnceLock::new();

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum FleetQuery {
    Servers,
    Config,
    Alerts,
    History {
        id: String,
        minutes: u32,
    },
    Dashboard {
        id: String,
        minutes: u32,
        end: Option<u64>,
    },
    Logs {
        id: String,
        minutes: u32,
        search: String,
        end: Option<u64>,
    },
    Trace {
        id: String,
    },
}

fn server_path(api: &str, id: &str) -> Result<String, String> {
    if id.is_empty()
        || id.len() > 64
        || matches!(id, "." | "..")
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.:-".contains(&b))
    {
        return Err("Invalid server ID".into());
    }
    Ok(format!("{api}/servers/{id}"))
}

#[tauri::command]
pub async fn fleet_query(port: u16, query: FleetQuery) -> Result<Value, String> {
    if port == 0 {
        return Err("Fleet Monitor port must be between 1 and 65535".into());
    }
    let address = format!("127.0.0.1:{port}");
    let api = format!("http://{address}/api");
    let client = CLIENT
        .get_or_init(|| {
            reqwest::Client::builder()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .timeout(Duration::from_secs(12))
                .build()
        })
        .as_ref()
        .map_err(|_| "Could not initialize the monitoring client")?;

    let request = match query {
        FleetQuery::Servers => client.get(format!("{api}/servers")),
        FleetQuery::Config => client.get(format!("{api}/config")),
        FleetQuery::Alerts => client.get(format!("{api}/alerts")),
        FleetQuery::History { id, minutes } => client
            .get(format!("{}/history", server_path(&api, &id)?))
            .query(&[("minutes", minutes.clamp(5, 1440))]),
        FleetQuery::Dashboard { id, minutes, end } => {
            let request = client
                .get(format!("{}/dashboard", server_path(&api, &id)?))
                .query(&[("minutes", minutes.clamp(5, 1440))]);
            match end {
                Some(end) => request.query(&[("end", end)]),
                None => request,
            }
        }
        FleetQuery::Logs {
            id,
            minutes,
            search,
            end,
        } => {
            if search.len() > 200 {
                return Err("Log search is limited to 200 UTF-8 bytes".into());
            }
            let request = client
                .get(format!("{}/logs", server_path(&api, &id)?))
                .query(&[
                    ("minutes", minutes.clamp(5, 1440).to_string()),
                    ("limit", "120".into()),
                    ("search", search),
                ]);
            match end {
                Some(end) => request.query(&[("end", end)]),
                None => request,
            }
        }
        FleetQuery::Trace { id } => {
            if id.len() != 32 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err("Enter a 32-character hexadecimal trace ID".into());
            }
            client.get(format!("{api}/traces/{id}"))
        }
    };

    let mut response = request
        .header("Accept", "application/json")
        .send()
        .await
        .map_err(|_| {
            format!("Could not reach Fleet Monitor at {address}. Check the stack or SSH tunnel.")
        })?;
    if !response.status().is_success() {
        return Err(format!(
            "Fleet Monitor at {address} returned HTTP {}",
            response.status().as_u16()
        ));
    }
    let mut body = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| "Fleet Monitor response was interrupted")?
    {
        if chunk.len() > MAX_RESPONSE_BYTES - body.len() {
            return Err("Fleet Monitor response exceeds 8 MiB".into());
        }
        body.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&body).map_err(|_| {
        format!("Expected Fleet Monitor JSON from {address}. Check the local API port.")
    })
}
