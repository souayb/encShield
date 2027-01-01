//! CPU clocks, temperatures, battery, power profile and power consumption on Linux, read from
//! `/sys` and `/proc` without administrator rights (in the same shape as Windows' `power.ps1`):
//!
//! - Clocks: `cpufreq` (`scaling_cur_freq` against `base_frequency`, or `cpuinfo_max_freq`),
//!   falling back to `/proc/cpuinfo` where there is no cpufreq (most VMs).
//! - Temperatures: ACPI thermal zones (`/sys/class/thermal`) and the CPU's hwmon sensor
//!   (coretemp, k10temp, zenpower).
//! - Battery and charger: `/sys/class/power_supply`. Power profile: `platform_profile`, else the
//!   cpufreq governor.
//! - Power: RAPL energy counters (`/sys/class/powercap/intel-rapl:*`, also used by AMD) sampled
//!   over a short window: CPU package, cores, graphics, memory, and `psys` (the whole platform) where
//!   present. The kernel restricts them to root by default since 2020 (power side channels), so the
//!   note says how to allow reading them. The battery's discharge rate gives the whole computer's
//!   draw on battery; hwmon power sensors add GPUs such as amdgpu.

use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde_json::{json, Value};

use crate::power_draw::{round_watts, PowerComponent, PowerDraw};

/// RAPL sampling window, matching macOS's IOReport window.
const WINDOW: Duration = Duration::from_millis(250);

pub fn get_power_info() -> Result<Value, String> {
    Ok(power_info_at(Path::new("/"), WINDOW))
}

fn read(root: &Path, path: impl AsRef<Path>) -> Option<String> {
    fs::read_to_string(root.join(path.as_ref().strip_prefix("/").unwrap_or(path.as_ref())))
        .ok()
        .map(|s| s.trim().to_string())
}

/// Entries of a directory whose names pass `keep`, sorted (missing directory: none).
fn entries(root: &Path, dir: &str, keep: impl Fn(&str) -> bool) -> Vec<(String, PathBuf)> {
    let mut out: Vec<(String, PathBuf)> = fs::read_dir(root.join(dir.trim_start_matches('/')))
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| {
            let name = e.file_name().to_string_lossy().into_owned();
            keep(&name).then(|| (name, e.path()))
        })
        .collect();
    out.sort_by_key(|(name, _)| natural_key(name));
    out
}

/// `cpu10` after `cpu9`: text, then the number.
fn natural_key(name: &str) -> (String, u64) {
    let digits: String = name
        .chars()
        .rev()
        .take_while(|c| c.is_ascii_digit())
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    (
        name[..name.len() - digits.len()].to_string(),
        digits.parse().unwrap_or(0),
    )
}

fn file(path: &Path, name: &str) -> Option<String> {
    fs::read_to_string(path.join(name))
        .ok()
        .map(|s| s.trim().to_string())
}

fn file_num(path: &Path, name: &str) -> Option<i64> {
    file(path, name)?.parse().ok()
}

pub fn power_info_at(root: &Path, window: Duration) -> Value {
    let cpuinfo = read(root, "/proc/cpuinfo").unwrap_or_default();
    let cpus = online_cpus(root);
    let clocks = clocks(&cpus, &cpuinfo);
    let (battery_percent, on_ac) = battery_state(root);
    let zones = thermal_zones(root);
    let power = power_draw(root, window, on_ac);
    json!({
        "cpuName": Some(cpu_name(&cpuinfo)).filter(|n| !n.is_empty()).unwrap_or_else(|| format!("{} processor", std::env::consts::ARCH)),
        "baseMhz": clocks.base_mhz,
        "baseKind": clocks.base_kind,
        "cores": physical_cores(&cpus).max(1).min(cpus.len().max(1)),
        "logical": cpus.len(),
        "performancePct": clocks.performance_pct,
        "corePerformancePct": clocks.core_pct,
        "thermalZones": zones,
        "batteryPercent": battery_percent,
        "onAc": on_ac,
        "powerPlan": power_plan(root),
        "platform": "linux",
        "power": (!power.is_empty() || power.note.is_some()).then_some(power),
        "note": (clocks.base_mhz == 0).then_some("This system doesn't report CPU clock speeds (no cpufreq, nothing in /proc/cpuinfo), which is common in virtual machines."),
    })
}

/// `model name` on x86, `Model` or `Hardware` on ARM boards.
pub fn cpu_name(cpuinfo: &str) -> String {
    for key in ["model name", "Model", "Hardware", "cpu model"] {
        if let Some(value) = cpuinfo.lines().find_map(|l| {
            l.split_once(':')
                .filter(|(k, _)| k.trim() == key)
                .map(|(_, v)| v.trim().to_string())
        }) {
            if !value.is_empty() {
                return value;
            }
        }
    }
    String::new()
}

/// Online CPU numbers (`cpu0` usually has no `online` file and is always online).
fn online_cpus(root: &Path) -> Vec<(u32, PathBuf)> {
    entries(root, "/sys/devices/system/cpu", |n| {
        n.strip_prefix("cpu")
            .is_some_and(|d| !d.is_empty() && d.bytes().all(|b| b.is_ascii_digit()))
    })
    .into_iter()
    .filter(|(_, path)| file_num(path, "online").unwrap_or(1) == 1)
    .filter_map(|(name, path)| Some((name[3..].parse().ok()?, path)))
    .collect()
}

fn physical_cores(cpus: &[(u32, PathBuf)]) -> usize {
    let mut ids: Vec<(i64, i64)> = cpus
        .iter()
        .filter_map(|(_, p)| {
            Some((
                file_num(&p.join("topology"), "physical_package_id").unwrap_or(0),
                file_num(&p.join("topology"), "core_id")?,
            ))
        })
        .collect();
    ids.sort();
    ids.dedup();
    if ids.is_empty() {
        cpus.len()
    } else {
        ids.len()
    }
}

struct Clocks {
    base_mhz: u64,
    /// `base` (the rated clock: above 100% is boosting) or `max` (the top clock).
    base_kind: &'static str,
    performance_pct: u64,
    core_pct: Vec<u64>,
}

fn clocks(cpus: &[(u32, PathBuf)], cpuinfo: &str) -> Clocks {
    let freq = |cpu: &Path, name: &str| {
        file_num(&cpu.join("cpufreq"), name)
            .filter(|v| *v > 0)
            .map(|khz| khz as u64 / 1000)
    };
    let mut current: Vec<u64> = cpus
        .iter()
        .filter_map(|(_, p)| freq(p, "scaling_cur_freq"))
        .collect();
    if current.len() != cpus.len() {
        // No cpufreq (VMs, some ARM boards): /proc/cpuinfo's `cpu MHz`, one per processor.
        current = cpuinfo
            .lines()
            .filter_map(|l| {
                l.split_once(':')
                    .filter(|(k, _)| k.trim() == "cpu MHz")
                    .and_then(|(_, v)| v.trim().parse::<f64>().ok())
            })
            .map(|mhz| mhz.round() as u64)
            .collect();
    }
    let first = cpus.first().map(|(_, p)| p.clone()).unwrap_or_default();
    let (base, kind) = match freq(&first, "base_frequency") {
        Some(base) => (base, "base"),
        None => (
            freq(&first, "cpuinfo_max_freq")
                .or_else(|| current.iter().copied().max())
                .unwrap_or(0),
            "max",
        ),
    };
    if base == 0 || current.is_empty() {
        return Clocks {
            base_mhz: 0,
            base_kind: kind,
            performance_pct: 0,
            core_pct: Vec::new(),
        };
    }
    let pct = |mhz: u64| ((mhz as f64 / base as f64) * 100.0).round() as u64;
    let core_pct: Vec<u64> = current.iter().map(|m| pct(*m)).collect();
    let average = current.iter().sum::<u64>() / current.len() as u64;
    Clocks {
        base_mhz: base,
        base_kind: kind,
        performance_pct: pct(average),
        core_pct,
    }
}

/// ACPI thermal zones plus the CPU's own hwmon sensor, in °C.
fn thermal_zones(root: &Path) -> Vec<Value> {
    let mut zones = Vec::new();
    for (_, path) in entries(root, "/sys/class/thermal", |n| {
        n.starts_with("thermal_zone")
    }) {
        let (Some(kind), Some(milli)) = (file(&path, "type"), file_num(&path, "temp")) else {
            continue;
        };
        let celsius = milli as f64 / 1000.0;
        if celsius > 1.0 && celsius < 150.0 {
            zones.push(json!({ "name": zone_label(&kind), "sensor": kind, "celsius": (celsius * 10.0).round() / 10.0 }));
        }
    }
    for (_, path) in entries(root, "/sys/class/hwmon", |n| n.starts_with("hwmon")) {
        let Some(chip) = file(&path, "name") else {
            continue;
        };
        if !matches!(
            chip.as_str(),
            "coretemp" | "k10temp" | "zenpower" | "cpu_thermal"
        ) {
            continue;
        }
        for (name, _) in entries(&path, "", |n| {
            n.starts_with("temp") && n.ends_with("_input")
        }) {
            let index = &name[..name.len() - "_input".len()];
            let label = file(&path, &format!("{index}_label")).unwrap_or_else(|| "CPU".into());
            // coretemp lists every core; the package (or Tctl/Tdie on AMD) is the CPU's own figure.
            if !(label.starts_with("Package") || matches!(label.as_str(), "Tctl" | "Tdie" | "CPU"))
            {
                continue;
            }
            let Some(milli) = file_num(&path, &name) else {
                continue;
            };
            let celsius = milli as f64 / 1000.0;
            if celsius > 1.0 && celsius < 150.0 {
                zones.push(json!({ "name": format!("CPU ({label})"), "sensor": format!("{chip} {label}"), "celsius": (celsius * 10.0).round() / 10.0 }));
            }
        }
    }
    zones
}

pub fn zone_label(kind: &str) -> String {
    match kind {
        "x86_pkg_temp" => "CPU package".into(),
        "acpitz" => "ACPI".into(),
        "cpu-thermal" | "cpu_thermal" | "soc-thermal" => "CPU".into(),
        "iwlwifi_1" | "iwlwifi" => "Wi-Fi".into(),
        other => other.into(),
    }
}

/// Batteries that power the computer (`scope` = `Device` is a mouse or headset).
fn system_batteries(root: &Path) -> Vec<PathBuf> {
    entries(root, "/sys/class/power_supply", |_| true)
        .into_iter()
        .filter(|(_, p)| {
            file(p, "type").as_deref() == Some("Battery")
                && file(p, "scope").as_deref() != Some("Device")
        })
        .map(|(_, p)| p)
        .collect()
}

fn battery_state(root: &Path) -> (Option<i64>, bool) {
    let batteries = system_batteries(root);
    let percent = batteries.iter().find_map(|p| file_num(p, "capacity"));
    let chargers: Vec<i64> = entries(root, "/sys/class/power_supply", |_| true)
        .into_iter()
        .filter(|(_, p)| {
            matches!(
                file(p, "type").as_deref(),
                Some("Mains" | "USB" | "USB_C" | "USB_PD")
            )
        })
        .filter_map(|(_, p)| file_num(&p, "online"))
        .collect();
    let on_ac = if chargers.is_empty() {
        !batteries
            .iter()
            .any(|p| file(p, "status").as_deref() == Some("Discharging"))
    } else {
        chargers.contains(&1)
    };
    (percent, on_ac)
}

/// `platform_profile` (firmware power mode), else the cpufreq governor and energy preference.
fn power_plan(root: &Path) -> Option<String> {
    if let Some(profile) =
        read(root, "/sys/firmware/acpi/platform_profile").filter(|p| !p.is_empty())
    {
        let words = profile.replace('-', " ");
        let mut chars = words.chars();
        return chars
            .next()
            .map(|c| c.to_uppercase().chain(chars).collect());
    }
    let governor = read(
        root,
        "/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor",
    )?;
    Some(
        match read(
            root,
            "/sys/devices/system/cpu/cpu0/cpufreq/energy_performance_preference",
        ) {
            Some(epp) if !epp.is_empty() && epp != "default" => {
                format!("{governor} ({})", epp.replace('_', " "))
            }
            _ => governor,
        },
    )
}

struct RaplZone {
    /// `intel-rapl:0:1`.
    id: String,
    name: String,
    path: PathBuf,
    max_range: Option<u64>,
}

/// RAPL zones (`intel-rapl:0`, `intel-rapl:0:1`...); the MMIO duplicates are skipped.
fn rapl_zones(root: &Path) -> Vec<RaplZone> {
    entries(root, "/sys/class/powercap", |n| {
        n.starts_with("intel-rapl:")
    })
    .into_iter()
    .filter_map(|(id, path)| {
        Some(RaplZone {
            name: file(&path, "name")?,
            max_range: file_num(&path, "max_energy_range_uj").map(|v| v as u64),
            path,
            id,
        })
    })
    .collect()
}

/// Microjoules used between two counter readings, allowing for one wraparound.
pub fn energy_delta(before: u64, after: u64, max_range: Option<u64>) -> Option<u64> {
    if after >= before {
        Some(after - before)
    } else {
        max_range.map(|max| max - before + after)
    }
}

/// A readable name for a RAPL zone; `packages` is how many CPU packages there are.
pub fn rapl_label(name: &str, packages: usize) -> String {
    if let Some(n) = name.strip_prefix("package-") {
        return if packages > 1 {
            format!("CPU package {n}")
        } else {
            "CPU package".into()
        };
    }
    match name {
        "core" => "CPU cores".into(),
        "uncore" => "Integrated graphics".into(),
        "dram" => "Memory".into(),
        "psys" => "Platform".into(),
        other => other.into(),
    }
}

fn power_draw(root: &Path, window: Duration, on_ac: bool) -> PowerDraw {
    let mut draw = PowerDraw::default();
    let mut notes = Vec::new();

    // RAPL: two readings over `window`.
    let zones = rapl_zones(root);
    if !zones.is_empty() {
        let read_all = || -> Result<Vec<Option<u64>>, ErrorKind> {
            zones
                .iter()
                .map(|z| match fs::read_to_string(z.path.join("energy_uj")) {
                    Ok(s) => Ok(s.trim().parse().ok()),
                    Err(e) if e.kind() == ErrorKind::PermissionDenied => {
                        Err(ErrorKind::PermissionDenied)
                    }
                    Err(_) => Ok(None),
                })
                .collect()
        };
        match read_all() {
            Err(_) => notes.push(
                "CPU power needs read access to the RAPL energy counters, which Linux limits to root because they can leak information \
                 through power side channels. To allow it until the next restart: sudo chmod o+r /sys/class/powercap/intel-rapl:*/energy_uj"
                    .to_string(),
            ),
            Ok(before) => {
                let started = Instant::now();
                std::thread::sleep(window);
                let after = read_all().unwrap_or_default();
                let seconds = started.elapsed().as_secs_f64();
                let packages = zones.iter().filter(|z| z.name.starts_with("package-")).count();
                for ((zone, b), a) in zones.iter().zip(before).zip(after) {
                    let (Some(b), Some(a)) = (b, a) else { continue };
                    let Some(uj) = energy_delta(b, a, zone.max_range) else { continue };
                    let watts = round_watts(uj as f64 / 1e6 / seconds);
                    if zone.name == "psys" {
                        draw.system_watts = Some(watts);
                        draw.system_source = Some("RAPL platform counter".into());
                    } else {
                        // `intel-rapl:0:1` is measured inside `intel-rapl:0`.
                        let parent = zone.id.rsplit_once(':').filter(|(p, _)| p.contains(':')).map(|(p, _)| p);
                        let part_of = parent.and_then(|p| zones.iter().find(|z| z.id == p)).map(|z| rapl_label(&z.name, packages));
                        draw.components.push(PowerComponent { name: rapl_label(&zone.name, packages), watts, part_of });
                    }
                }
            }
        }
    }

    // Battery: discharge (or charge) rate.
    for battery in system_batteries(root) {
        let watts = file_num(&battery, "power_now")
            .map(|uw| uw as f64 / 1e6)
            .or_else(|| {
                Some(
                    file_num(&battery, "current_now")? as f64
                        * file_num(&battery, "voltage_now")? as f64
                        / 1e12,
                )
            });
        let Some(watts) = watts.map(|w| round_watts(w.abs())).filter(|w| *w > 0.0) else {
            continue;
        };
        match file(&battery, "status").as_deref() {
            Some("Discharging") => {
                *draw.battery_watts.get_or_insert(0.0) += watts;
                if draw.system_source.as_deref() != Some("RAPL platform counter") && !on_ac {
                    draw.system_watts = Some(round_watts(draw.system_watts.unwrap_or(0.0) + watts));
                    draw.system_source = Some("battery discharge rate".into());
                }
            }
            Some("Charging") => *draw.battery_watts.get_or_insert(0.0) -= watts,
            _ => {}
        }
    }
    draw.battery_watts = draw.battery_watts.map(round_watts);

    // hwmon power sensors (amdgpu and similar), in microwatts.
    for (_, path) in entries(root, "/sys/class/hwmon", |n| n.starts_with("hwmon")) {
        let Some(chip) = file(&path, "name") else {
            continue;
        };
        let Some(uw) =
            file_num(&path, "power1_average").or_else(|| file_num(&path, "power1_input"))
        else {
            continue;
        };
        let watts = uw as f64 / 1e6;
        if !(0.0..2000.0).contains(&watts) {
            continue;
        }
        let name = match chip.as_str() {
            "amdgpu" => "GPU (amdgpu)".to_string(),
            "nouveau" => "GPU (nouveau)".to_string(),
            _ => file(&path, "power1_label")
                .map(|l| format!("{chip} {l}"))
                .unwrap_or(chip),
        };
        draw.components.push(PowerComponent {
            name,
            watts: round_watts(watts),
            part_of: None,
        });
    }

    if draw.system_watts.is_none() && notes.is_empty() {
        notes.push(if on_ac {
            "The whole-computer figure is shown on battery (from its discharge rate) or on Intel systems with a RAPL platform counter.".to_string()
        } else {
            "This system reports no whole-computer power figure.".to_string()
        });
    }
    if draw.is_empty() && zones.is_empty() && system_batteries(root).is_empty() {
        notes = vec!["This system exposes no power sensors (no RAPL counters, battery or hwmon power readings), which is common in virtual machines.".into()];
    }
    draw.note = (!notes.is_empty()).then(|| notes.join(" "));
    draw
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::TempDir;

    fn put(root: &Path, path: &str, value: &str) {
        let full = root.join(path.trim_start_matches('/'));
        fs::create_dir_all(full.parent().unwrap()).unwrap();
        fs::write(full, format!("{value}\n")).unwrap();
    }

    /// A 2-core Intel laptop on battery with RAPL readable.
    #[cfg(unix)]
    fn laptop() -> TempDir {
        let dir = TempDir::new().unwrap();
        let r = dir.path();
        put(r, "/proc/cpuinfo", "processor\t: 0\nmodel name\t: Intel(R) Core(TM) i7-1165G7 @ 2.80GHz\ncpu MHz\t\t: 2800.000\n\nprocessor\t: 1\nmodel name\t: Intel(R) Core(TM) i7-1165G7 @ 2.80GHz\n");
        for (cpu, cur) in [(0, "4200000"), (1, "1400000")] {
            let base = format!("/sys/devices/system/cpu/cpu{cpu}");
            put(r, &format!("{base}/cpufreq/scaling_cur_freq"), cur);
            put(r, &format!("{base}/cpufreq/base_frequency"), "2800000");
            put(r, &format!("{base}/cpufreq/cpuinfo_max_freq"), "4700000");
            put(r, &format!("{base}/cpufreq/scaling_governor"), "powersave");
            put(
                r,
                &format!("{base}/cpufreq/energy_performance_preference"),
                "balance_performance",
            );
            put(r, &format!("{base}/topology/physical_package_id"), "0");
            put(r, &format!("{base}/topology/core_id"), &cpu.to_string());
        }
        put(r, "/sys/devices/system/cpu/cpu1/online", "1");
        put(r, "/sys/class/thermal/thermal_zone0/type", "x86_pkg_temp");
        put(r, "/sys/class/thermal/thermal_zone0/temp", "61000");
        put(r, "/sys/class/thermal/thermal_zone1/type", "acpitz");
        put(r, "/sys/class/thermal/thermal_zone1/temp", "0");
        put(r, "/sys/class/hwmon/hwmon2/name", "coretemp");
        put(r, "/sys/class/hwmon/hwmon2/temp1_label", "Package id 0");
        put(r, "/sys/class/hwmon/hwmon2/temp1_input", "62000");
        put(r, "/sys/class/hwmon/hwmon2/temp2_label", "Core 0");
        put(r, "/sys/class/hwmon/hwmon2/temp2_input", "60000");
        put(r, "/sys/class/power_supply/BAT0/type", "Battery");
        put(r, "/sys/class/power_supply/BAT0/capacity", "71");
        put(r, "/sys/class/power_supply/BAT0/status", "Discharging");
        put(r, "/sys/class/power_supply/BAT0/power_now", "9850000");
        put(r, "/sys/class/power_supply/AC/type", "Mains");
        put(r, "/sys/class/power_supply/AC/online", "0");
        put(r, "/sys/class/power_supply/hidpp_battery_0/type", "Battery");
        put(r, "/sys/class/power_supply/hidpp_battery_0/scope", "Device");
        put(r, "/sys/class/power_supply/hidpp_battery_0/capacity", "20");
        put(r, "/sys/firmware/acpi/platform_profile", "low-power");
        for (zone, name) in [
            ("intel-rapl:0", "package-0"),
            ("intel-rapl:0:0", "core"),
            ("intel-rapl:0:1", "uncore"),
        ] {
            put(r, &format!("/sys/class/powercap/{zone}/name"), name);
            put(
                r,
                &format!("/sys/class/powercap/{zone}/energy_uj"),
                "1000000",
            );
            put(
                r,
                &format!("/sys/class/powercap/{zone}/max_energy_range_uj"),
                "262143328850",
            );
        }
        put(r, "/sys/class/powercap/intel-rapl-mmio:0/name", "package-0");
        dir
    }

    // Linux sysfs names contain `:` (intel-rapl:0), which Windows paths can't hold.
    #[cfg(unix)]
    #[test]
    fn reads_a_linux_laptop() {
        let dir = laptop();
        let info = power_info_at(dir.path(), Duration::from_millis(10));
        assert_eq!(info["cpuName"], "Intel(R) Core(TM) i7-1165G7 @ 2.80GHz");
        assert_eq!(info["platform"], "linux");
        assert_eq!(info["logical"], 2);
        assert_eq!(info["cores"], 2);
        assert_eq!(info["baseMhz"], 2800);
        assert_eq!(info["baseKind"], "base");
        assert_eq!(info["corePerformancePct"], json!([150, 50]));
        assert_eq!(info["performancePct"], 100);
        assert_eq!(info["batteryPercent"], 71);
        assert_eq!(info["onAc"], false);
        assert_eq!(info["powerPlan"], "Low power");
        let zones: Vec<&str> = info["thermalZones"]
            .as_array()
            .unwrap()
            .iter()
            .map(|z| z["name"].as_str().unwrap())
            .collect();
        assert_eq!(zones, vec!["CPU package", "CPU (Package id 0)"]);
        // Counters didn't move in the fixture: 0 W, but the components are listed.
        let power = &info["power"];
        assert_eq!(power["systemWatts"], 9.85);
        assert_eq!(power["systemSource"], "battery discharge rate");
        assert_eq!(power["batteryWatts"], 9.85);
        let parts: Vec<&str> = power["components"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| c["name"].as_str().unwrap())
            .collect();
        assert_eq!(
            parts,
            vec!["CPU package", "CPU cores", "Integrated graphics"]
        );
        assert_eq!(power["components"][0].get("partOf"), None);
        assert_eq!(power["components"][1]["partOf"], "CPU package");
    }

    #[test]
    fn governor_and_cpuinfo_fallbacks() {
        let dir = TempDir::new().unwrap();
        let r = dir.path();
        put(r, "/proc/cpuinfo", "processor\t: 0\nmodel name\t: QEMU Virtual CPU\ncpu MHz\t\t: 2399.998\n\nprocessor\t: 1\ncpu MHz\t\t: 2399.998\n");
        put(r, "/sys/devices/system/cpu/cpu0/topology/core_id", "0");
        put(r, "/sys/devices/system/cpu/cpu1/topology/core_id", "1");
        let info = power_info_at(r, Duration::from_millis(1));
        assert_eq!(info["baseMhz"], 2400);
        assert_eq!(info["baseKind"], "max");
        assert_eq!(info["corePerformancePct"], json!([100, 100]));
        assert_eq!(info["onAc"], true);
        assert_eq!(info["batteryPercent"], Value::Null);
        assert!(info["power"]["note"]
            .as_str()
            .unwrap()
            .contains("virtual machines"));
        put(
            r,
            "/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor",
            "schedutil",
        );
        assert_eq!(power_plan(r).as_deref(), Some("schedutil"));
    }

    #[cfg(unix)]
    #[test]
    fn unreadable_rapl_explains_how_to_allow_it() {
        use std::os::unix::fs::PermissionsExt;
        let dir = laptop();
        let counter = dir.path().join("sys/class/powercap/intel-rapl:0/energy_uj");
        fs::set_permissions(&counter, fs::Permissions::from_mode(0o000)).unwrap();
        // Root can read anything, so the restriction only shows for other users.
        if fs::read_to_string(&counter).is_ok() {
            return;
        }
        let info = power_info_at(dir.path(), Duration::from_millis(1));
        assert!(
            info["power"]["note"]
                .as_str()
                .unwrap()
                .contains("chmod o+r"),
            "{}",
            info["power"]
        );
        assert!(info["power"]["components"].as_array().unwrap().is_empty());
        assert_eq!(
            info["power"]["systemWatts"], 9.85,
            "battery still gives the whole-computer draw"
        );
    }

    #[test]
    fn energy_counter_wraparound() {
        assert_eq!(energy_delta(100, 350, None), Some(250));
        assert_eq!(energy_delta(900, 100, Some(1000)), Some(200));
        assert_eq!(energy_delta(900, 100, None), None);
    }

    #[test]
    fn labels() {
        assert_eq!(rapl_label("package-0", 1), "CPU package");
        assert_eq!(rapl_label("package-1", 2), "CPU package 1");
        assert_eq!(rapl_label("dram", 1), "Memory");
        assert_eq!(zone_label("x86_pkg_temp"), "CPU package");
        assert_eq!(
            cpu_name("Hardware\t: BCM2835\nModel\t\t: Raspberry Pi 4 Model B Rev 1.4\n"),
            "Raspberry Pi 4 Model B Rev 1.4"
        );
    }

    /// Reads this machine's real sensors (prints them) when run on Linux.
    #[cfg(target_os = "linux")]
    #[test]
    fn live_read() {
        let info = get_power_info().unwrap();
        eprintln!("{}", serde_json::to_string_pretty(&info).unwrap());
        assert!(info["logical"].as_u64() > Some(0), "{info}");
    }

    #[test]
    fn charging_battery_and_amdgpu() {
        let dir = TempDir::new().unwrap();
        let r = dir.path();
        put(r, "/sys/class/power_supply/BAT1/type", "Battery");
        put(r, "/sys/class/power_supply/BAT1/status", "Charging");
        put(r, "/sys/class/power_supply/BAT1/current_now", "2000000");
        put(r, "/sys/class/power_supply/BAT1/voltage_now", "12000000");
        put(r, "/sys/class/power_supply/ADP1/type", "Mains");
        put(r, "/sys/class/power_supply/ADP1/online", "1");
        put(r, "/sys/class/hwmon/hwmon0/name", "amdgpu");
        put(r, "/sys/class/hwmon/hwmon0/power1_average", "35000000");
        let draw = power_draw(r, Duration::from_millis(1), true);
        assert_eq!(draw.battery_watts, Some(-24.0));
        assert_eq!(draw.system_watts, None);
        assert_eq!(
            draw.components,
            vec![PowerComponent {
                name: "GPU (amdgpu)".into(),
                watts: 35.0,
                part_of: None
            }]
        );
    }
}
