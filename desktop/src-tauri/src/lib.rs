mod commands;

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_shell::init())
        .plugin(tauri_plugin_dialog::init())
        .manage(commands::system_monitor::MonitorState::default())
        .manage(commands::network::NetworkState::default())
        .manage(commands::sensors::SensorState::default())
        .manage(commands::admin_access::AdminAccessState::default())
        .manage(commands::cleaner::ProjectCleanerState::default())
        .invoke_handler(tauri::generate_handler![
            commands::system_monitor::get_system_snapshot,
            commands::system_monitor::kill_process,
            commands::server_monitoring::fleet_query,
            commands::server_monitoring::fleet_setup_server,
            commands::server_monitoring::fleet_setup_hub,
            commands::disk_analyzer::scan_directory,
            commands::disk_analyzer::reveal_in_file_manager,
            commands::network::get_network_snapshot,
            commands::privacy::get_privacy_info,
            commands::privacy::run_privacy_capture,
            commands::sensors::get_sensor_report,
            commands::processes::audit_processes,
            commands::sensors::reset_sensor_access,
            commands::sensors::open_privacy_pane,
            commands::admin_access::get_admin_access,
            commands::cleaner::scan_cleaner_candidates,
            commands::cleaner::clean_items,
            commands::cleaner::scan_project_artifacts,
            commands::cleaner::clean_project_artifacts,
            commands::security::run_security_checks,
            commands::startup::list_startup_entries,
            commands::startup::set_startup_entry_enabled,
            commands::advanced::list_installed_apps,
            commands::advanced::uninstall_app,
            commands::advanced::list_drivers,
            commands::advanced::get_power_info,
            commands::ai::ai_http,
            commands::ai::ai_claude_code,
            commands::ai::ai_codex,
            commands::facelock::facelock,
            commands::facelock::facelock_update,
            commands::threat::investigate_program,
            commands::threat::stop_program,
            commands::threat::defender_scan,
            commands::threat::block_program_network,
            commands::threat::disable_program_task,
            commands::threat::quarantine_program,
            commands::threat::list_quarantine,
            commands::threat::restore_quarantined,
            commands::threat::delete_quarantined,
        ])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}
