use desktop_core::ai_proxy::{ProxyRequest, ProxyResponse};

use super::blocking;

/// Sends one AI Analyst API request from the app process (no browser Origin; see core::ai_proxy).
#[tauri::command]
pub async fn ai_http(request: ProxyRequest) -> Result<ProxyResponse, String> {
    blocking(move || desktop_core::ai_proxy::send(request)).await?
}
