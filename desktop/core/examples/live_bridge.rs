//! Live-data helper for the browser preview (`npm run dev`) on macOS and
//! Linux, where the PowerShell probes in `live/` don't exist. The Vite dev
//! server starts it with `cargo run --example live_bridge` and talks to it over
//! stdin/stdout, one JSON object per line:
//!
//!   in:  {"id": 1, "command": "run_security_checks", "args": {}}
//!   out: {"id": 1, "data": {...}}   or   {"id": 1, "error": "..."}
//!
//! No network port is opened. Read-only like the PowerShell bridge: commands
//! that change the machine are refused here too, not only in `live/`.

use desktop_core::network::NetworkMonitor;
use desktop_core::system_monitor::SystemMonitor;
use desktop_core::{
    advanced, cleaner, disk_analyzer, fs_utils, privacy, security, startup, threat,
};
use serde_json::{json, Value};
use std::io::{BufRead, Write};
use std::sync::{Arc, Mutex, OnceLock};

fn to_json<T: serde::Serialize>(value: T) -> Result<Value, String> {
    serde_json::to_value(value).map_err(|e| e.to_string())
}

struct State {
    // Created on first use: priming the CPU sampler sleeps briefly.
    system: OnceLock<Mutex<SystemMonitor>>,
    network: Mutex<NetworkMonitor>,
    sensors: Mutex<desktop_core::sensors::SensorMonitor>,
    admin: Mutex<desktop_core::admin_access::AdminAccessMonitor>,
    history: Mutex<desktop_core::browser_history::HistoryReader>,
    // Started on first use, so a preview that never opens the page doesn't run it.
    live: OnceLock<desktop_core::live_watch::LiveWatch>,
    recovery: desktop_core::recovery::Recovery,
}

fn run(state: &State, command: &str, args: &Value) -> Result<Value, String> {
    let text = |key: &str| {
        args.get(key)
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string()
    };
    match command {
        "get_system_snapshot" => {
            let system = state.system.get_or_init(|| Mutex::new(SystemMonitor::new()));
            to_json(system.lock().unwrap_or_else(|p| p.into_inner()).snapshot())
        }
        "get_network_snapshot" => to_json(state.network.lock().unwrap_or_else(|p| p.into_inner()).snapshot()),
        // Read-only: site names and times from browser history (the watchlist asks for it).
        "get_live_report" => to_json(state.live.get_or_init(desktop_core::live_watch::LiveWatch::start).report()),
        // Harmless: a shell that sleeps, with a reverse-shell-looking comment.
        "run_live_self_test" => desktop_core::live_watch::self_test().and_then(to_json),
        "get_firewall_report" => to_json(desktop_core::firewall::report(args.get("elevated").and_then(Value::as_bool).unwrap_or(false))),
        "add_firewall_rule" => serde_json::from_value::<desktop_core::firewall::NewRule>(args.get("rule").cloned().unwrap_or(Value::Null))
            .map_err(|e| e.to_string())
            .and_then(|rule| desktop_core::firewall::add_rule(&rule))
            .and_then(to_json),
        "remove_firewall_rule" => desktop_core::firewall::remove_rule(args.get("id").and_then(Value::as_str).unwrap_or("")).and_then(to_json),
        "fix_firewall_setting" => desktop_core::firewall::fix_setting(args.get("id").and_then(Value::as_str).unwrap_or("")).and_then(to_json),
        "get_site_visits" => {
            let since = args.get("sinceMs").and_then(Value::as_u64).unwrap_or(0);
            to_json(state.history.lock().unwrap_or_else(|p| p.into_inner()).visits_since(since))
        }
        "run_security_checks" => to_json(security::run_security_checks()),
        "list_startup_entries" => startup::list_startup_entries().and_then(to_json),
        "scan_cleaner_candidates" => to_json(cleaner::scan_cleaner_candidates()),
        "scan_directory" => {
            let depth = args.get("maxDepth").and_then(Value::as_u64).unwrap_or(2) as usize;
            disk_analyzer::scan_directory(&text("path"), depth).and_then(to_json)
        }
        // Recovery only reads the drive. Saving files stays in the desktop app.
        "recovery_volumes" => desktop_core::recovery::volumes::list().and_then(to_json),
        "recovery_start" => {
            let target = serde_json::from_value(args.get("target").cloned().unwrap_or(Value::Null)).map_err(|e| e.to_string())?;
            let deep = args.get("deep").and_then(Value::as_bool).unwrap_or(true);
            state.recovery.start(target, deep).map(|()| Value::Null)
        }
        "recovery_status" => {
            let number = |key: &str| args.get(key).and_then(Value::as_u64).unwrap_or(0);
            to_json(state.recovery.status(number("scan"), number("from") as usize))
        }
        "recovery_stop" => {
            state.recovery.stop();
            Ok(Value::Null)
        }
        "recovery_preview" => {
            let id = args.get("id").and_then(Value::as_u64).unwrap_or(u64::MAX) as usize;
            state.recovery.preview(id).and_then(to_json)
        }
        "get_privacy_info" => to_json(privacy::info()),
        "investigate_program" => threat::investigate(&text("path")).and_then(to_json),
        "list_quarantine" => threat::list_quarantine().and_then(to_json),
        "audit_processes" => to_json(desktop_core::processes::audit()),
        "get_sensor_report" => {
            let hours = args.get("hours").and_then(Value::as_u64).unwrap_or(24) as u32;
            to_json(state.sensors.lock().unwrap_or_else(|p| p.into_inner()).report(hours))
        }
        "get_admin_access" => {
            let hours = args.get("hours").and_then(Value::as_u64).unwrap_or(24) as u32;
            to_json(state.admin.lock().unwrap_or_else(|p| p.into_inner()).report(hours))
        }
        // Opens System Settings; changes nothing.
        "open_privacy_pane" => desktop_core::sensors::open_privacy_pane(&text("pane")).map(|_| Value::Null),
        "list_installed_apps" => advanced::list_installed_apps(),
        "list_drivers" => advanced::list_drivers(),
        "get_power_info" => advanced::get_power_info(),
        // Opens Finder; changes nothing on the machine.
        "reveal_in_file_manager" => fs_utils::reveal_in_file_manager(std::path::Path::new(&text("path"))).map(|_| Value::Null),
        other => Err(format!("{other} isn't available in the browser preview, which is read-only. Use the desktop app.")),
    }
}

fn main() {
    let state = Arc::new(State {
        system: OnceLock::new(),
        network: Mutex::new(NetworkMonitor::new()),
        sensors: Mutex::default(),
        admin: Mutex::default(),
        history: Mutex::default(),
        live: OnceLock::new(),
        recovery: Default::default(),
    });
    let stdout = Arc::new(Mutex::new(std::io::stdout()));
    for line in std::io::stdin().lock().lines() {
        let Ok(line) = line else { break };
        let Ok(request) = serde_json::from_str::<Value>(&line) else {
            continue;
        };
        let (state, stdout) = (state.clone(), stdout.clone());
        // One thread per request so a slow scan doesn't stall the 3 s polls.
        std::thread::spawn(move || {
            let id = request.get("id").cloned().unwrap_or(Value::Null);
            let command = request
                .get("command")
                .and_then(Value::as_str)
                .unwrap_or_default();
            let args = request.get("args").cloned().unwrap_or(json!({}));
            let reply = match run(&state, command, &args) {
                Ok(data) => json!({ "id": id, "data": data }),
                Err(error) => json!({ "id": id, "error": error }),
            };
            if let Ok(mut out) = stdout.lock() {
                let _ = writeln!(out, "{reply}");
                let _ = out.flush();
            }
        });
    }
}
