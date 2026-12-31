//! Sends the AI Analyst's API requests from the app process instead of its web view,
//! so they carry no browser Origin: some Anthropic organizations refuse browser (CORS)
//! requests. Only model API calls are forwarded (see `validate`); the Node
//! counterpart for the browser preview is live/aiProxy.ts, with the same rules.

use std::time::Duration;

use serde::{Deserialize, Serialize};

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProxyRequest {
    pub url: String,
    pub method: String,
    pub headers: Vec<(String, String)>,
    pub body: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProxyResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: String,
}

/// Browser-only or hop-by-hop headers; the browser-access one is what marks a request as CORS.
const DROP_REQUEST: [&str; 6] = [
    "host",
    "origin",
    "referer",
    "content-length",
    "connection",
    "anthropic-dangerous-direct-browser-access",
];
/// The body is returned decoded, so these would describe the wrong bytes.
const DROP_RESPONSE: [&str; 4] = [
    "content-encoding",
    "content-length",
    "transfer-encoding",
    "connection",
];
/// Long analyses on large windows can take minutes.
const TIMEOUT: Duration = Duration::from_secs(600);

/// Only GET/POST, https (or http to this PC), and an Anthropic API path (`/v1/...`).
pub fn validate(req: &ProxyRequest) -> Result<(), String> {
    if req.method != "GET" && req.method != "POST" {
        return Err("Only GET and POST are forwarded".into());
    }
    let (rest, local_only) = if let Some(rest) = req.url.strip_prefix("https://") {
        (rest, false)
    } else if let Some(rest) = req.url.strip_prefix("http://") {
        (rest, true)
    } else {
        return Err("Only https API URLs (or http on this PC) are allowed".into());
    };
    let (authority, path) = match rest.find(['/', '?', '#']) {
        Some(i) => rest.split_at(i),
        None => (rest, ""),
    };
    if authority.is_empty() || authority.contains('@') {
        return Err("Invalid API URL".into());
    }
    if local_only {
        let host = authority
            .rsplit_once(':')
            .map(|(h, _)| h)
            .unwrap_or(authority);
        if host != "localhost" && host != "127.0.0.1" {
            return Err("Only https API URLs (or http on this PC) are allowed".into());
        }
    }
    let path = path.split(['?', '#']).next().unwrap_or("");
    if !is_model_api_path(path) {
        return Err(
            "Only model API paths (/v1/..., /chat/completions, /models) are forwarded".into(),
        );
    }
    Ok(())
}

/// Anthropic or OpenAI-compatible model API paths: `/v1/...`, `.../chat/completions`, `.../models[/id]`.
pub fn is_model_api_path(path: &str) -> bool {
    if path.contains("/v1/") || path.ends_with("/chat/completions") || path.ends_with("/models") {
        return true;
    }
    // .../models/<id>
    match path.rsplit_once('/') {
        Some((head, id)) => !id.is_empty() && head.ends_with("/models"),
        None => false,
    }
}

/// Blocking: call from a worker thread (the Tauri command uses `spawn_blocking`).
pub fn send(req: ProxyRequest) -> Result<ProxyResponse, String> {
    validate(&req)?;
    let client = reqwest::blocking::Client::builder()
        .timeout(TIMEOUT)
        .build()
        .map_err(|e| format!("Couldn't set up the HTTP client: {e}"))?;
    let method = if req.method == "POST" {
        reqwest::Method::POST
    } else {
        reqwest::Method::GET
    };
    let mut builder = client.request(method, req.url.as_str());
    for (name, value) in &req.headers {
        if !DROP_REQUEST.contains(&name.to_ascii_lowercase().as_str()) {
            builder = builder.header(name.as_str(), value.as_str());
        }
    }
    if let Some(body) = req.body {
        builder = builder.body(body);
    }
    let response = builder
        .send()
        .map_err(|e| format!("Couldn't reach the API: {e}"))?;
    let status = response.status().as_u16();
    let headers = response
        .headers()
        .iter()
        .filter(|(name, _)| !DROP_RESPONSE.contains(&name.as_str()))
        .filter_map(|(name, value)| {
            value
                .to_str()
                .ok()
                .map(|v| (name.as_str().to_string(), v.to_string()))
        })
        .collect();
    let body = response
        .text()
        .map_err(|e| format!("Couldn't read the API response: {e}"))?;
    Ok(ProxyResponse {
        status,
        headers,
        body,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req(method: &str, url: &str) -> ProxyRequest {
        ProxyRequest {
            url: url.into(),
            method: method.into(),
            headers: vec![],
            body: None,
        }
    }

    #[test]
    fn forwards_only_anthropic_style_api_calls() {
        assert!(validate(&req("POST", "https://api.anthropic.com/v1/messages")).is_ok());
        assert!(validate(&req(
            "GET",
            "https://api.anthropic.com/v1/models/claude-opus-5-5?beta=true"
        ))
        .is_ok());
        assert!(validate(&req(
            "POST",
            "https://gateway.example.com/anthropic/v1/messages"
        ))
        .is_ok());
        assert!(validate(&req("POST", "http://localhost:4000/v1/messages")).is_ok());
        assert!(validate(&req("POST", "http://127.0.0.1:8787/v1/messages")).is_ok());

        assert!(validate(&req("DELETE", "https://api.anthropic.com/v1/messages")).is_err());
        assert!(
            validate(&req("POST", "http://api.anthropic.com/v1/messages")).is_err(),
            "plain http off this PC"
        );
        assert!(
            validate(&req("POST", "http://localhost:80@evil.example/v1/x")).is_err(),
            "userinfo trick"
        );
        assert!(validate(&req(
            "POST",
            "https://user:pw@api.anthropic.com/v1/messages"
        ))
        .is_err());
        assert!(
            validate(&req("GET", "https://intranet.example/admin")).is_err(),
            "not an API path"
        );
        assert!(
            validate(&req("GET", "https://example.com/x?next=/v1/")).is_err(),
            "/v1/ only in the query"
        );
        assert!(validate(&req("GET", "file:///C:/Windows/win.ini")).is_err());

        // OpenAI-compatible servers: Ollama, LM Studio, GLM's cloud API.
        assert!(validate(&req("POST", "http://localhost:11434/v1/chat/completions")).is_ok());
        assert!(validate(&req(
            "POST",
            "https://open.bigmodel.cn/api/paas/v4/chat/completions"
        ))
        .is_ok());
        assert!(validate(&req("GET", "https://open.bigmodel.cn/api/paas/v4/models")).is_ok());
        assert!(validate(&req("GET", "https://example.com/api/models/x/secrets")).is_err());
        assert!(validate(&req("POST", "https://example.com/chat/completions/x")).is_err());
    }
}
