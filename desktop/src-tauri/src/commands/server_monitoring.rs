use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{sync::OnceLock, time::Duration};

const MAX_RESPONSE_BYTES: usize = 8 * 1024 * 1024;
static CLIENT: OnceLock<Result<reqwest::Client, reqwest::Error>> = OnceLock::new();

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ServerSetup {
    action: Option<String>,
    id: String,
    name: String,
    ssh_host: String,
    install_wazuh: bool,
    existing_server: bool,
    registration_directory: Option<String>,
}

#[tauri::command]
pub async fn fleet_setup_server(
    app: tauri::AppHandle,
    port: u16,
    request: ServerSetup,
) -> Result<Value, String> {
    let script_name = if cfg!(windows) {
        "setup-server.ps1"
    } else {
        "setup-server.pl"
    };
    run_fleet_script(app, port, script_name, request).await
}

#[tauri::command]
pub async fn fleet_setup_hub(app: tauri::AppHandle, port: u16) -> Result<Value, String> {
    if !cfg!(windows) {
        return Err("Local Fleet hub setup is available on Windows.".into());
    }
    run_fleet_script(app, port, "setup-hub.ps1", ()).await
}

async fn run_fleet_script(
    app: tauri::AppHandle,
    port: u16,
    script_name: &'static str,
    request: impl Serialize,
) -> Result<Value, String> {
    use std::{
        io::Write,
        path::PathBuf,
        process::{Command, Stdio},
    };
    use tauri::{path::BaseDirectory, Manager};

    if port == 0 {
        return Err("Enter a valid Fleet Monitor port.".into());
    }
    let resource = format!("monitoring/{script_name}");
    let source = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join(&resource);
    let script = if cfg!(debug_assertions) && source.is_file() {
        source
    } else {
        app.path()
            .resolve(&resource, BaseDirectory::Resource)
            .map_err(|error| error.to_string())?
    };
    if !cfg!(windows) && !cfg!(debug_assertions) && std::env::var_os("FLEET_SETUP_DIR").is_none() {
        return Err(
            "Set FLEET_SETUP_DIR to the directory mounted as the hub’s registered-server inventory."
                .into(),
        );
    }
    let input = serde_json::to_vec(&request).map_err(|error| error.to_string())?;
    tauri::async_runtime::spawn_blocking(move || {
        #[cfg(windows)]
        let (mut command, port_flag) = {
            use std::os::windows::process::CommandExt;
            let mut command = Command::new("powershell.exe");
            command
                .args(["-NoProfile", "-NonInteractive", "-File"])
                .creation_flags(0x0800_0000);
            (command, "-HubPort")
        };
        #[cfg(not(windows))]
        let (mut command, port_flag) = (Command::new("perl"), "--hub-port");
        let mut child = command
            .arg(script)
            .arg(port_flag)
            .arg(port.to_string())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|error| error.to_string())?;
        child
            .stdin
            .take()
            .ok_or("Could not open Fleet setup input.")?
            .write_all(&input)
            .map_err(|error| error.to_string())?;
        let result = child
            .wait_with_output()
            .map_err(|error| error.to_string())?;
        if !result.status.success() {
            return Err(String::from_utf8_lossy(&result.stderr).trim().to_owned());
        }
        serde_json::from_slice(&result.stdout)
            .map_err(|_| "Fleet setup did not return a result.".into())
    })
    .await
    .map_err(|error| error.to_string())?
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum FleetQuery {
    Servers,
    Config,
    Alerts,
    AlertConfiguration,
    SaveAlertConfiguration {
        configuration: Value,
    },
    History {
        id: String,
        minutes: u32,
    },
    Dashboard {
        id: String,
        minutes: u32,
        end: Option<u64>,
    },
    Security {
        id: String,
        minutes: u32,
        end: Option<u64>,
    },
    SecurityDetail {
        id: String,
        section: String,
        minutes: u32,
        end: Option<u64>,
        offset: u32,
        search: String,
        severity: Option<String>,
        policy: Option<String>,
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
        FleetQuery::AlertConfiguration => client.get(format!("{api}/alert-configuration")),
        FleetQuery::SaveAlertConfiguration { configuration } => client
            .put(format!("{api}/alert-configuration"))
            .header("x-fleet-request", "1")
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(configuration.to_string()),
        FleetQuery::History { id, minutes } => client
            .get(format!("{}/history", server_path(&api, &id)?))
            .query(&[("minutes", minutes.clamp(5, 1440))]),
        FleetQuery::Dashboard {
            ref id,
            minutes,
            end,
        }
        | FleetQuery::Security {
            ref id,
            minutes,
            end,
        } => {
            let view = if matches!(query, FleetQuery::Dashboard { .. }) {
                "dashboard"
            } else {
                "security"
            };
            let request = client
                .get(format!("{}/{view}", server_path(&api, id)?))
                .query(&[("minutes", minutes.clamp(5, 1440))]);
            let request = if view == "security" {
                request.timeout(Duration::from_secs(48))
            } else {
                request
            };
            match end {
                Some(end) => request.query(&[("end", end)]),
                None => request,
            }
        }
        FleetQuery::SecurityDetail {
            id,
            section,
            minutes,
            end,
            offset,
            search,
            severity,
            policy,
        } => {
            if search.len() > 160 {
                return Err("Security search is limited to 160 UTF-8 bytes".into());
            }
            let mut params = vec![
                ("section", section),
                ("minutes", minutes.clamp(5, 1440).to_string()),
                ("offset", offset.to_string()),
                ("search", search),
            ];
            if let Some(end) = end {
                params.push(("end", end.to_string()));
            }
            if let Some(severity) = severity {
                params.push(("severity", severity));
            }
            if let Some(policy) = policy {
                params.push(("policy", policy));
            }
            client
                .get(format!("{}/security/detail", server_path(&api, &id)?))
                .timeout(Duration::from_secs(48))
                .query(&params)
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
    let status = response.status();
    if !status.is_success() && !matches!(status.as_u16(), 400 | 403 | 409 | 422) {
        return Err(format!(
            "Fleet Monitor at {address} returned HTTP {}",
            status.as_u16()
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
    if !status.is_success() {
        let error = serde_json::from_slice::<Value>(&body).unwrap_or(Value::Null);
        return Err(error.get("error").and_then(Value::as_str).map_or_else(
            || {
                format!(
                    "Fleet Monitor at {address} returned HTTP {}",
                    status.as_u16()
                )
            },
            |message| message.chars().take(500).collect(),
        ));
    }
    serde_json::from_slice(&body).map_err(|_| {
        format!("Expected Fleet Monitor JSON from {address}. Check the local API port.")
    })
}
