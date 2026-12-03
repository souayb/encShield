use desktop_core::firewall::{self, FirewallReport, NewRule};

use super::blocking;

#[tauri::command]
pub async fn get_firewall_report(elevated: Option<bool>) -> Result<FirewallReport, String> {
    blocking(move || firewall::report(elevated.unwrap_or(false))).await
}

#[tauri::command]
pub async fn add_firewall_rule(rule: NewRule) -> Result<(), String> {
    blocking(move || firewall::add_rule(&rule)).await?
}

#[tauri::command]
pub async fn remove_firewall_rule(id: String) -> Result<(), String> {
    blocking(move || firewall::remove_rule(&id)).await?
}

#[tauri::command]
pub async fn fix_firewall_setting(id: String) -> Result<(), String> {
    blocking(move || firewall::fix_setting(&id)).await?
}
