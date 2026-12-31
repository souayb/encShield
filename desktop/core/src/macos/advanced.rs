//! macOS versions of the Advanced pages' probes, returning the same JSON shapes
//! as the Windows scripts (`core/scripts/installed-apps.ps1`, `drivers.ps1`,
//! `power.ps1`) so the pages don't need to know which system they're on.
//!
//! - Installed apps: the `.app` bundles in /Applications and ~/Applications
//!   (what Finder and Launchpad show). Uninstall moves the app to the Trash, the
//!   standard way on a Mac; apps that are part of macOS are refused.
//! - Drivers: loaded kernel extensions (`kmutil`) and system extensions
//!   (`systemextensionsctl`), the macOS equivalents of device drivers.
//! - Power: CPU model and core layout (`sysctl`), battery and power source
//!   (`pmset -g batt`), Low Power Mode (`pmset -g`) and the thermal warning level
//!   (`pmset -g therm`). Apple silicon exposes clock speeds and temperatures only
//!   to root (`powermetrics`), so those are reported as unavailable, not guessed.

use serde_json::{json, Value};
use std::path::{Component, Path, PathBuf};

use super::{code_signature_details, is_admin_user, run, PROBE_TIMEOUT};

struct AppRoot {
    id: &'static str,
    dir: PathBuf,
    scope: &'static str,
}

fn app_roots() -> Vec<AppRoot> {
    let mut roots = vec![AppRoot {
        id: "apps",
        dir: PathBuf::from("/Applications"),
        scope: "machine",
    }];
    if let Some(home) = dirs::home_dir() {
        roots.push(AppRoot {
            id: "user-apps",
            dir: home.join("Applications"),
            scope: "user",
        });
    }
    roots
}

fn is_app(path: &Path) -> bool {
    path.extension()
        .is_some_and(|e| e.eq_ignore_ascii_case("app"))
        && path.is_dir()
}

/// `.app` bundles directly in the root, or one folder down (e.g. /Applications/Utilities,
/// or vendors' own folders such as "Adobe Photoshop 2025/").
fn find_apps(root: &Path) -> Vec<PathBuf> {
    let mut apps = Vec::new();
    let Ok(entries) = std::fs::read_dir(root) else {
        return apps;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if is_app(&path) {
            apps.push(path);
        } else if path.is_dir() && !path.is_symlink() {
            if let Ok(inner) = std::fs::read_dir(&path) {
                apps.extend(inner.flatten().map(|e| e.path()).filter(|p| is_app(p)));
            }
        }
    }
    apps.sort();
    apps
}

/// Spotlight's `kMDItemDateAdded` and `kMDItemPhysicalSize` for every app in one call:
/// `mdls -raw` prints the values NUL-separated, in order, `(null)` when unknown.
fn spotlight_facts(apps: &[PathBuf]) -> Vec<(Option<String>, Option<u64>)> {
    let mut args: Vec<&str> = vec![
        "-raw",
        "-name",
        "kMDItemDateAdded",
        "-name",
        "kMDItemPhysicalSize",
    ];
    let paths: Vec<String> = apps
        .iter()
        .map(|p| p.to_string_lossy().to_string())
        .collect();
    args.extend(paths.iter().map(String::as_str));
    let values: Vec<String> = match run("/usr/bin/mdls", &args, PROBE_TIMEOUT) {
        Ok(out) => out.stdout.split('\0').map(str::to_string).collect(),
        Err(_) => vec![],
    };
    parse_spotlight_values(&values, apps.len())
}

pub fn parse_spotlight_values(
    values: &[String],
    count: usize,
) -> Vec<(Option<String>, Option<u64>)> {
    (0..count)
        .map(|i| {
            let date = values
                .get(i * 2)
                .filter(|v| v.len() >= 10 && v.as_bytes()[4] == b'-')
                .map(|v| v[..10].to_string());
            let size = values.get(i * 2 + 1).and_then(|v| v.trim().parse().ok());
            (date, size)
        })
        .collect()
}

fn info_plist(app: &Path) -> Option<plist::Dictionary> {
    plist::Value::from_file(app.join("Contents/Info.plist"))
        .ok()?
        .into_dictionary()
}

/// `Google LLC (EQHXZ8M8AV)` → `Google LLC`.
fn publisher(signer: &str) -> String {
    match signer.rsplit_once(" (") {
        Some((name, team)) if team.ends_with(')') => name.to_string(),
        _ => signer.to_string(),
    }
}

pub fn list_installed_apps() -> Result<Value, String> {
    let mut found: Vec<(&AppRoot, PathBuf)> = Vec::new();
    let roots = app_roots();
    for root in &roots {
        found.extend(find_apps(&root.dir).into_iter().map(|p| (root, p)));
    }
    let paths: Vec<PathBuf> = found.iter().map(|(_, p)| p.clone()).collect();
    let facts = spotlight_facts(&paths);
    // codesign -dv is fast (no verification) but still a process per app; run them side by side.
    let signatures: Vec<(String, bool)> = std::thread::scope(|scope| {
        let handles: Vec<_> = paths
            .iter()
            .map(|p| scope.spawn(move || code_signature_details(&p.to_string_lossy())))
            .collect();
        handles
            .into_iter()
            .map(|h| h.join().unwrap_or_default())
            .collect()
    });

    let apps: Vec<Value> = found
        .iter()
        .zip(facts)
        .zip(signatures)
        .map(|(((root, path), (date, size)), (signer, platform))| {
            let plist = info_plist(path);
            let field = |k: &str| plist.as_ref().and_then(|d| d.get(k)).and_then(|v| v.as_string()).map(str::to_string);
            let relative = path.strip_prefix(&root.dir).unwrap_or(path).to_string_lossy().to_string();
            let name = field("CFBundleDisplayName")
                .or_else(|| field("CFBundleName"))
                .filter(|n| !n.trim().is_empty())
                .unwrap_or_else(|| path.file_stem().map(|s| s.to_string_lossy().to_string()).unwrap_or_default());
            json!({
                "id": format!("{}|{}", root.id, relative),
                "name": name,
                "publisher": publisher(&signer),
                "version": field("CFBundleShortVersionString").or_else(|| field("CFBundleVersion")).unwrap_or_default(),
                "installDate": date,
                "sizeBytes": size,
                "location": path.to_string_lossy(),
                "scope": root.scope,
                // Apps that ship with macOS (Safari) live on the sealed system and can't be removed.
                "canUninstall": !platform,
            })
        })
        .collect();
    Ok(json!({ "isAdmin": is_admin_user(), "apps": apps }))
}

/// Resolves an id from `list_installed_apps` back to the app, refusing anything that
/// isn't a `.app` (at most one folder deep) inside a known root.
pub fn resolve_app_id(id: &str) -> Option<PathBuf> {
    let (root_id, relative) = id.split_once('|')?;
    let root = app_roots().into_iter().find(|r| r.id == root_id)?;
    let relative = Path::new(relative);
    let parts: Vec<Component> = relative.components().collect();
    if parts.is_empty()
        || parts.len() > 2
        || !parts.iter().all(|c| matches!(c, Component::Normal(_)))
    {
        return None;
    }
    if !relative
        .extension()
        .is_some_and(|e| e.eq_ignore_ascii_case("app"))
    {
        return None;
    }
    Some(root.dir.join(relative))
}

/// Moves the app to the Trash (restorable from there). Finder asks for an administrator
/// password itself when the app belongs to another user or the system.
pub fn uninstall_app(id: &str) -> Result<(), String> {
    let path = resolve_app_id(id).ok_or("Unknown program")?;
    if !is_app(&path) {
        return Err("That app is no longer installed. Rescan and try again.".into());
    }
    // The app as it really is on disk must still be inside its root (no symlink tricks).
    let real = std::fs::canonicalize(&path).map_err(|e| e.to_string())?;
    let root_ok = app_roots()
        .iter()
        .any(|r| std::fs::canonicalize(&r.dir).is_ok_and(|dir| real.starts_with(dir)));
    if !root_ok {
        return Err(
            "Refusing to remove an app that resolves outside the Applications folders".into(),
        );
    }
    if code_signature_details(&real.to_string_lossy()).1 {
        return Err("This app is part of macOS and can't be removed.".into());
    }
    if std::env::current_exe().is_ok_and(|exe| exe.starts_with(&real)) {
        return Err("This is EncShield itself".into());
    }
    trash::delete(&real).map_err(|e| format!("Couldn't move the app to the Trash: {e}"))
}

pub fn list_drivers() -> Result<Value, String> {
    let mut drivers = Vec::new();
    if let Ok(out) = run(
        "/usr/bin/kmutil",
        &["showloaded", "--list-only"],
        PROBE_TIMEOUT,
    ) {
        drivers.extend(parse_kmutil(&out.stdout));
    }
    if let Ok(out) = run("/usr/bin/systemextensionsctl", &["list"], PROBE_TIMEOUT) {
        drivers.extend(parse_system_extensions(&out.stdout));
    }
    Ok(json!({ "drivers": drivers }))
}

/// `kmutil showloaded --list-only`: `Index Refs Address Size Wired Name (Version) UUID <Linked Against>`.
pub fn parse_kmutil(text: &str) -> Vec<Value> {
    text.lines()
        .filter_map(|line| {
            let open = line.find(" (")?;
            let close = open + line[open..].find(')')?;
            let name = line[..open].split_whitespace().last()?;
            if !name.contains('.') {
                return None;
            }
            let version = &line[open + 2..close];
            let apple = name.starts_with("com.apple.");
            Some(json!({
                "device": name,
                "deviceClass": "Kernel extension",
                "provider": if apple { "Apple".to_string() } else { vendor(name) },
                "version": version,
                "date": Value::Null,
                // macOS only loads signed kernel extensions.
                "signed": true,
                "signer": if apple { "Apple" } else { "" },
                "inf": name,
            }))
        })
        .collect()
}

/// `systemextensionsctl list` rows (tab-separated):
/// `enabled  active  teamID  bundleID (version/build)  name  [state]`.
pub fn parse_system_extensions(text: &str) -> Vec<Value> {
    text.lines()
        .filter(|line| !line.starts_with("enabled") && !line.starts_with("---"))
        .filter_map(|line| {
            let cols: Vec<&str> = line.split('\t').map(str::trim).filter(|c| !c.is_empty()).collect();
            let bundle_col = cols.iter().position(|c| c.contains(" (") && c.ends_with(')'))?;
            let team = if bundle_col > 0 { cols[bundle_col - 1] } else { "" };
            let (bundle, version) = cols[bundle_col].split_once(" (")?;
            let version = version.trim_end_matches(')').split('/').next().unwrap_or_default();
            let name = cols.get(bundle_col + 1).copied().unwrap_or(bundle);
            let state = cols.get(bundle_col + 2).copied().unwrap_or("").trim_matches(['[', ']']);
            Some(json!({
                "device": name,
                "deviceClass": if state.is_empty() { "System extension".to_string() } else { format!("System extension ({state})") },
                "provider": vendor(bundle),
                "version": version,
                "date": Value::Null,
                "signed": team != "-" && !team.is_empty(),
                "signer": team,
                "inf": bundle,
            }))
        })
        .collect()
}

/// `com.docker.vmnetd` → `docker`: the organisation part of a reverse-DNS id.
fn vendor(bundle: &str) -> String {
    bundle.split('.').nth(1).unwrap_or(bundle).to_string()
}

pub fn get_power_info() -> Result<Value, String> {
    let sysctl = |name: &str| {
        run("/usr/sbin/sysctl", &["-n", name], PROBE_TIMEOUT)
            .ok()
            .filter(|o| o.code == 0)
            .map(|o| o.stdout.trim().to_string())
    };
    let num = |name: &str| sysctl(name).and_then(|v| v.parse::<u64>().ok());
    let pmset = |args: &[&str]| {
        run("/usr/bin/pmset", args, PROBE_TIMEOUT)
            .map(|o| o.stdout)
            .unwrap_or_default()
    };

    let base_mhz = num("hw.cpufrequency").map(|hz| hz / 1_000_000).unwrap_or(0);
    let therm = parse_therm(&pmset(&["-g", "therm"]));
    let (battery, on_ac) = parse_battery(&pmset(&["-g", "batt"]));
    // Intel Macs report a speed limit (100 = not throttled); Apple silicon exposes no clock to non-root.
    let performance = if base_mhz > 0 {
        therm.speed_limit.unwrap_or(100)
    } else {
        0
    };
    let logical = num("hw.logicalcpu").unwrap_or(0);
    // Apple silicon: live clocks (IOReport) and temperatures (HID sensors), no admin rights needed.
    let hw = if base_mhz == 0 {
        crate::macos::hw_sensors::read(std::time::Duration::from_millis(250))
    } else {
        None
    };
    let sensors = hw.as_ref().map(|h| h.sensors.clone()).unwrap_or_default();
    let zones: Vec<Value> = sensors.iter().map(|s| json!({ "name": crate::macos::hw_sensors::sensor_label(&s.name), "sensor": s.name, "celsius": s.celsius })).collect();
    let has_clocks = hw.as_ref().is_some_and(|h| !h.clusters.is_empty());
    let power = mac_power(
        on_ac,
        hw.as_ref().map(|h| h.power.clone()).unwrap_or_default(),
        base_mhz > 0,
    );
    Ok(json!({
        "cpuName": sysctl("machdep.cpu.brand_string").unwrap_or_default(),
        "baseMhz": base_mhz,
        "cores": num("hw.physicalcpu").unwrap_or(0),
        "logical": logical,
        "performancePct": performance,
        "corePerformancePct": if base_mhz > 0 { vec![performance; logical as usize] } else { vec![] },
        "thermalZones": zones,
        "cpuCelsius": crate::macos::hw_sensors::cpu_celsius(&sensors),
        "clusters": hw.as_ref().map(|h| h.clusters.clone()).unwrap_or_default(),
        "coreSpeeds": hw.as_ref().map(|h| h.cores.clone()).unwrap_or_default(),
        "batteryPercent": battery,
        "onAc": on_ac,
        "powerPlan": parse_power_mode(&pmset(&["-g"])),
        "platform": "macos",
        "power": power,
        "thermalState": therm.state,
        "performanceCores": num("hw.perflevel0.physicalcpu"),
        "efficiencyCores": num("hw.perflevel1.physicalcpu"),
        "note": if base_mhz > 0 {
            Some("macOS reports a speed limit instead of a live clock: 100% means the CPU isn't being throttled. Temperatures need administrator access (powermetrics), so they aren't shown.")
        } else if !has_clocks && sensors.is_empty() {
            Some("This Mac didn't report clock speeds or temperatures through the usual interfaces (IOReport and the chip's thermal sensors). The thermal state is macOS's own throttling signal.")
        } else if !has_clocks {
            Some("This Mac didn't report clock speeds through IOReport, so only temperatures are shown.")
        } else if sensors.is_empty() {
            Some("This Mac didn't report temperatures through its thermal sensors, so only clock speeds are shown.")
        } else {
            None
        },
    }))
}

/// Whole-computer draw from the battery gauge plus the chip's components (Apple silicon).
fn mac_power(
    on_ac: bool,
    components: Vec<crate::power_draw::PowerComponent>,
    intel: bool,
) -> Option<crate::power_draw::PowerDraw> {
    let mut power = crate::macos::hw_sensors::battery_telemetry(on_ac);
    power.components = components;
    if power.system_watts.is_none() {
        power.note = Some(if intel {
            "This Mac's battery gauge doesn't report live power, and Intel Macs don't expose per-component power without administrator access (powermetrics).".into()
        } else {
            "Only the chip's parts are measured: the whole-computer figure comes from the battery gauge, which desktop Macs don't have.".into()
        });
    }
    (!power.is_empty()).then_some(power)
}

pub struct Therm {
    pub state: String,
    pub speed_limit: Option<u64>,
}

/// `pmset -g therm`: "No thermal warning level has been recorded" when all is well,
/// otherwise a warning level, and on Intel `CPU_Speed_Limit = 100`.
pub fn parse_therm(text: &str) -> Therm {
    let speed_limit = text
        .lines()
        .find_map(|l| l.trim().strip_prefix("CPU_Speed_Limit"))
        .and_then(|v| v.trim().trim_start_matches('=').trim().parse().ok());
    let level = text
        .lines()
        .find(|l| l.to_lowercase().contains("thermal warning level") && !l.contains("No thermal"))
        .and_then(|l| l.rsplit(['=', ':', ' ']).find(|t| !t.is_empty()))
        .and_then(|v| v.trim().parse::<u32>().ok());
    let state = match level {
        None | Some(0) => "Nominal".to_string(),
        Some(1..=33) => "Fair (light throttling)".to_string(),
        Some(34..=66) => "Serious (throttling)".to_string(),
        Some(_) => "Critical (heavy throttling)".to_string(),
    };
    Therm { state, speed_limit }
}

/// `pmset -g batt`: "Now drawing from 'AC Power'" and " -InternalBattery-0 (id=…)\t35%; discharging; …".
pub fn parse_battery(text: &str) -> (Option<u64>, bool) {
    let on_ac = !text.contains("'Battery Power'");
    let percent = text
        .lines()
        .find(|l| l.contains("InternalBattery"))
        .and_then(|l| l.split(['\t', ' ', ';']).find(|t| t.ends_with('%')))
        .and_then(|t| t.trim_end_matches('%').parse().ok());
    (percent, on_ac)
}

/// `pmset -g`: `powermode N` (0 automatic, 1 low power, 2 high power) on Macs that have it,
/// else `lowpowermode 0/1`.
pub fn parse_power_mode(text: &str) -> Option<String> {
    let value = |key: &str| {
        text.lines().find_map(|l| {
            let mut parts = l.split_whitespace();
            (parts.next() == Some(key))
                .then(|| parts.next().and_then(|v| v.parse::<u32>().ok()))
                .flatten()
        })
    };
    match (value("powermode"), value("lowpowermode")) {
        (Some(1), _) | (_, Some(1)) => Some("Low Power Mode".into()),
        (Some(2), _) => Some("High Power Mode".into()),
        (Some(_), _) | (None, Some(_)) => Some("Automatic".into()),
        (None, None) => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spotlight_values_pair_up_per_app() {
        let raw: Vec<String> = "2026-10-28 20:24:18 +0000\x00338722816\x00(null)\x00(null)"
            .split('\0')
            .map(String::from)
            .collect();
        let facts = parse_spotlight_values(&raw, 2);
        assert_eq!(facts[0], (Some("2026-10-28".into()), Some(338_722_816)));
        assert_eq!(facts[1], (None, None));
        assert_eq!(parse_spotlight_values(&[], 1), vec![(None, None)]);
    }

    #[test]
    fn app_ids_stay_inside_the_application_folders() {
        assert_eq!(
            resolve_app_id("apps|Slack.app"),
            Some(PathBuf::from("/Applications/Slack.app"))
        );
        assert_eq!(
            resolve_app_id("apps|Utilities/Tool.app"),
            Some(PathBuf::from("/Applications/Utilities/Tool.app"))
        );
        assert!(resolve_app_id("apps|../Users/x/evil.app").is_none());
        assert!(resolve_app_id("apps|/etc/x.app").is_none());
        assert!(resolve_app_id("apps|a/b/c.app").is_none());
        assert!(resolve_app_id("apps|Slack").is_none());
        assert!(resolve_app_id("system|Safari.app").is_none());
        assert!(resolve_app_id("Slack.app").is_none());
    }

    #[test]
    fn reads_kernel_and_system_extensions() {
        let kmutil = "Index Refs Address            Size       Wired      Name (Version) UUID <Linked Against>\n\
            3  221 0                  0          0          com.apple.kpi.bsd (25.6.0) 19415F12-6E2D <>\n\
            190 0 0xfffffe0007a0c000 0x8000 0x8000 com.example.driver (1.2.3) 0A1B2C3D <8 5 4 3>\n";
        let k = parse_kmutil(kmutil);
        assert_eq!(k.len(), 2);
        assert_eq!(k[0]["provider"], "Apple");
        assert_eq!(k[1]["device"], "com.example.driver");
        assert_eq!(k[1]["version"], "1.2.3");
        assert_eq!(k[1]["provider"], "example");

        let sysext = "1 extension(s)\n--- com.apple.system_extension.network_extension\n\
            enabled\tactive\tteamID\tbundleID (version)\tname\t[state]\n\
            *\t*\tTA739QLA7A\tio.netbird.client.extension (0.59.0/59)\tNetBird Network Extension\t[activated enabled]\n";
        let s = parse_system_extensions(sysext);
        assert_eq!(s.len(), 1);
        assert_eq!(s[0]["device"], "NetBird Network Extension");
        assert_eq!(s[0]["version"], "0.59.0");
        assert_eq!(s[0]["signer"], "TA739QLA7A");
        assert_eq!(s[0]["deviceClass"], "System extension (activated enabled)");
        assert_eq!(s[0]["signed"], true);
    }

    #[test]
    fn reads_power_state() {
        assert_eq!(parse_battery("Now drawing from 'Battery Power'\n -InternalBattery-0 (id=23986275)\t35%; discharging; 0:43 remaining present: true\n"), (Some(35), false));
        assert_eq!(parse_battery("Now drawing from 'AC Power'\n"), (None, true));
        assert_eq!(
            parse_power_mode(" lowpowermode         0\n").as_deref(),
            Some("Automatic")
        );
        assert_eq!(
            parse_power_mode(" lowpowermode         1\n").as_deref(),
            Some("Low Power Mode")
        );
        assert_eq!(
            parse_power_mode(" powermode            2\n").as_deref(),
            Some("High Power Mode")
        );
        assert_eq!(parse_power_mode("nothing"), None);
        let calm = parse_therm("Note: No thermal warning level has been recorded\nNote: No performance warning level has been recorded\n");
        assert_eq!((calm.state.as_str(), calm.speed_limit), ("Nominal", None));
        let hot = parse_therm("Thermal Warning Level = 70\nCPU_Speed_Limit \t= 80\n");
        assert_eq!(
            (hot.state.as_str(), hot.speed_limit),
            ("Critical (heavy throttling)", Some(80))
        );
    }

    #[test]
    fn live_advanced_probes_work_on_this_mac() {
        if std::env::consts::OS != "macos" {
            return;
        }
        let apps = list_installed_apps().unwrap();
        assert!(
            apps["apps"].as_array().is_some_and(|a| !a.is_empty()),
            "{apps}"
        );
        let power = get_power_info().unwrap();
        eprintln!("{}", power["power"]);
        assert!(
            power["cpuName"].as_str().is_some_and(|n| !n.is_empty())
                && power["logical"].as_u64() > Some(0),
            "{power}"
        );
        assert!(list_drivers().unwrap()["drivers"]
            .as_array()
            .is_some_and(|d| !d.is_empty()));
    }
}
