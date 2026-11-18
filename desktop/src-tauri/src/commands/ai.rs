use desktop_core::ai_proxy::{ProxyRequest, ProxyResponse};
use desktop_core::claude_code::{ClaudeCodeRequest, ClaudeCodeResult};

use super::blocking;

/// Sends one AI Analyst API request from the app process (no browser Origin; see core::ai_proxy).
#[tauri::command]
pub async fn ai_http(request: ProxyRequest) -> Result<ProxyResponse, String> {
    blocking(move || desktop_core::ai_proxy::send(request)).await?
}

/// Runs the review with the Claude Code CLI on this PC (the user's own Claude plan; see core::claude_code).
#[tauri::command]
pub async fn ai_claude_code(request: ClaudeCodeRequest) -> Result<ClaudeCodeResult, String> {
    blocking(move || desktop_core::claude_code::run(request)).await?
}
