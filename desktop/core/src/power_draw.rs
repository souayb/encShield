//! Power consumption, in watts, as shown on the Power & Freq page.
//!
//! - macOS: the whole computer from the battery gauge's power telemetry (`AppleSmartBattery`,
//!   `PowerTelemetryData`), and CPU / GPU / Neural Engine / memory from IOReport's "Energy Model"
//!   (Apple silicon), both readable without administrator rights (`crate::macos::hw_sensors`).
//! - Linux: RAPL energy counters (`/sys/class/powercap`), the battery (`/sys/class/power_supply`)
//!   and hwmon power sensors such as amdgpu (`crate::linux::power`).
//!
//! Windows doesn't expose CPU package power without a hardware-sensor driver, so it reports none.

use serde::Serialize;

#[derive(Debug, Default, Serialize, Clone, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct PowerComponent {
    /// `CPU`, `GPU`, `Neural Engine`, `Memory`, `CPU package`...
    pub name: String,
    pub watts: f64,
    /// Measured inside another component (Linux: CPU cores within the CPU package), so it isn't
    /// added to the total.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub part_of: Option<String>,
}

#[derive(Debug, Default, Serialize, Clone, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct PowerDraw {
    /// What the whole computer is using right now.
    pub system_watts: Option<f64>,
    /// Where `system_watts` comes from, in plain words.
    pub system_source: Option<String>,
    /// Coming in from the charger.
    pub adapter_watts: Option<f64>,
    /// Battery flow: positive while discharging, negative while charging.
    pub battery_watts: Option<f64>,
    /// Parts of the computer measured separately (they don't add up to the system total).
    pub components: Vec<PowerComponent>,
    /// What couldn't be read, and how to enable it.
    pub note: Option<String>,
}

impl PowerDraw {
    pub fn is_empty(&self) -> bool {
        self.system_watts.is_none()
            && self.adapter_watts.is_none()
            && self.battery_watts.is_none()
            && self.components.is_empty()
    }
}

/// Watts rounded to 0.01 W.
pub fn round_watts(watts: f64) -> f64 {
    (watts * 100.0).round() / 100.0
}

/// Joules for an IOReport energy value in `unit` (`mJ`, `uJ`, `nJ`).
pub fn energy_joules(value: i64, unit: &str) -> Option<f64> {
    let scale = match unit.trim() {
        "J" => 1.0,
        "mJ" => 1e-3,
        "uJ" | "µJ" => 1e-6,
        "nJ" => 1e-9,
        _ => return None,
    };
    Some(value as f64 * scale)
}

/// The component an Apple silicon "Energy Model" channel belongs to. Multi-die chips prefix
/// channels with the die (`DIE_0_CPU Energy`), so they are summed per component.
pub fn apple_energy_component(channel: &str) -> Option<&'static str> {
    let name = channel
        .strip_prefix("DIE_")
        .and_then(|rest| rest.split_once('_').map(|(_, n)| n))
        .unwrap_or(channel);
    if name == "CPU Energy" {
        Some("CPU")
    } else if name == "GPU Energy" {
        Some("GPU")
    } else if name.starts_with("ANE") {
        Some("Neural Engine")
    } else if name.starts_with("DRAM") {
        Some("Memory")
    } else {
        None
    }
}

/// Watts per component from (channel, unit, energy) deltas over `seconds`, in a fixed order.
pub fn apple_components(energies: &[(String, String, i64)], seconds: f64) -> Vec<PowerComponent> {
    if seconds <= 0.0 {
        return Vec::new();
    }
    let order = ["CPU", "GPU", "Neural Engine", "Memory"];
    let mut sums = [None::<f64>; 4];
    for (channel, unit, value) in energies {
        let (Some(component), Some(joules)) =
            (apple_energy_component(channel), energy_joules(*value, unit))
        else {
            continue;
        };
        let slot = order
            .iter()
            .position(|o| *o == component)
            .expect("known component");
        *sums[slot].get_or_insert(0.0) += joules;
    }
    order
        .iter()
        .zip(sums)
        .filter_map(|(name, joules)| {
            joules.map(|j| PowerComponent {
                name: (*name).into(),
                watts: round_watts((j / seconds).max(0.0)),
                part_of: None,
            })
        })
        .collect()
}

/// `PowerTelemetryData` from the battery gauge (values in mW). `SystemLoad` is what the computer
/// uses, `SystemPowerIn` what comes from the charger, and `BatteryPower` the battery's share
/// (the gauge stores signed values in unsigned fields, so they are read as i64).
pub fn apple_telemetry(
    system_load_mw: Option<i64>,
    system_power_in_mw: Option<i64>,
    battery_power_mw: Option<i64>,
    on_ac: bool,
) -> PowerDraw {
    let watts = |mw: i64| round_watts(mw as f64 / 1000.0);
    // A gauge without live telemetry reports zero everywhere.
    let live = [system_load_mw, system_power_in_mw, battery_power_mw]
        .iter()
        .any(|v| v.is_some_and(|v| v != 0));
    if !live {
        return PowerDraw::default();
    }
    let battery = battery_power_mw.map(|mw| {
        // Unplugged, the battery can only be discharging.
        let mw = if on_ac { mw } else { mw.abs() };
        watts(mw)
    });
    PowerDraw {
        system_watts: system_load_mw.filter(|v| *v > 0).map(watts),
        system_source: Some("battery gauge".into()),
        adapter_watts: system_power_in_mw.filter(|v| *v > 0).map(watts),
        battery_watts: battery.filter(|w| *w != 0.0),
        ..Default::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn energy_units() {
        assert_eq!(energy_joules(1500, "mJ"), Some(1.5));
        assert_eq!(energy_joules(2_000_000, "uJ"), Some(2.0));
        assert_eq!(energy_joules(3_000_000_000, "nJ"), Some(3.0));
        assert_eq!(energy_joules(1, "W"), None);
    }

    #[test]
    fn apple_channels_map_to_components() {
        assert_eq!(apple_energy_component("CPU Energy"), Some("CPU"));
        assert_eq!(apple_energy_component("DIE_1_CPU Energy"), Some("CPU"));
        assert_eq!(apple_energy_component("GPU Energy"), Some("GPU"));
        assert_eq!(apple_energy_component("ANE0"), Some("Neural Engine"));
        assert_eq!(apple_energy_component("DRAM0"), Some("Memory"));
        // Per-cluster channels are already inside "CPU Energy".
        assert_eq!(apple_energy_component("PCPU0"), None);
        assert_eq!(apple_energy_component("GPU SRAM"), None);
    }

    #[test]
    fn apple_components_sum_dies_and_convert() {
        let e = |c: &str, u: &str, v: i64| (c.to_string(), u.to_string(), v);
        // 250 ms window: 1 J -> 4 W.
        let parts = apple_components(
            &[
                e("DIE_0_CPU Energy", "mJ", 500),
                e("DIE_1_CPU Energy", "mJ", 500),
                e("GPU Energy", "nJ", 250_000_000),
                e("ANE0", "mJ", 0),
                e("PCPU0", "mJ", 999),
            ],
            0.25,
        );
        assert_eq!(
            parts,
            vec![
                PowerComponent {
                    name: "CPU".into(),
                    watts: 4.0,
                    part_of: None
                },
                PowerComponent {
                    name: "GPU".into(),
                    watts: 1.0,
                    part_of: None
                },
                PowerComponent {
                    name: "Neural Engine".into(),
                    watts: 0.0,
                    part_of: None
                },
            ]
        );
        assert!(apple_components(&[e("CPU Energy", "mJ", 1)], 0.0).is_empty());
    }

    #[test]
    fn apple_telemetry_reads_system_and_battery() {
        // Plugged in, battery full: everything comes from the charger.
        let plugged = apple_telemetry(Some(26_445), Some(26_445), Some(0), true);
        assert_eq!(plugged.system_watts, Some(26.45));
        assert_eq!(plugged.adapter_watts, Some(26.45));
        assert_eq!(plugged.battery_watts, None);
        // On battery: the battery supplies the load.
        let unplugged = apple_telemetry(Some(9_120), Some(0), Some(-9_120), false);
        assert_eq!(unplugged.system_watts, Some(9.12));
        assert_eq!(unplugged.adapter_watts, None);
        assert_eq!(unplugged.battery_watts, Some(9.12));
        // No live telemetry (desktop Macs, older gauges).
        assert!(apple_telemetry(Some(0), Some(0), Some(0), true).is_empty());
        assert!(apple_telemetry(None, None, None, true).is_empty());
    }
}
