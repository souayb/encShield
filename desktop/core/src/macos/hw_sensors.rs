//! Live CPU clock speeds and chip temperatures on Apple silicon, without administrator rights.
//!
//! `powermetrics` needs root, but the data it shows comes from two sources any app may read
//! (the same ones Stats and macmon use):
//! - Clock speed: IOReport ("CPU Stats" group) counts how long each core and cluster spent in
//!   each performance state; the frequency of each state is in the power manager's (`pmgr`)
//!   `voltage-states*-sram` tables in the I/O Registry. Speed = residency-weighted average of
//!   the active states over a short sampling window.
//! - Temperature: the HID event system exposes the chip's thermal sensors (usage page 0xff00,
//!   usage 5) as temperature events.
//!
//! - Power: IOReport's "Energy Model" group counts the energy used by the CPU, GPU, Neural Engine
//!   and memory (sampled in the same window as the clocks), and the battery gauge
//!   (`AppleSmartBattery`, `PowerTelemetryData`) reports what the whole computer draws.
//!
//! All are private but long-stable Apple interfaces. Every call is defensive: anything missing
//! (a newer chip with different names, an Intel Mac) yields `None` and the page says so.

use serde::Serialize;

#[derive(Debug, Serialize, Clone, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct ClusterSpeed {
    /// e.g. `Performance cluster 2`.
    pub name: String,
    /// `performance` or `efficiency`.
    pub kind: String,
    /// Average clock while running (MHz); 0 when the cluster was idle the whole window.
    pub mhz: u32,
    pub max_mhz: u32,
    /// Share of the window the cluster was running, 0-100.
    pub active_pct: f32,
}

#[derive(Debug, Serialize, Clone, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct CoreSpeed {
    pub name: String,
    pub kind: String,
    pub mhz: u32,
    pub active_pct: f32,
}

#[derive(Debug, Serialize, Clone, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Sensor {
    pub name: String,
    pub celsius: f64,
}

#[derive(Debug, Default, Serialize, Clone, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct HwReading {
    pub clusters: Vec<ClusterSpeed>,
    pub cores: Vec<CoreSpeed>,
    pub sensors: Vec<Sensor>,
    /// Apple silicon: watts per component over the sampling window (IOReport "Energy Model").
    pub power: Vec<crate::power_draw::PowerComponent>,
}

/// Residencies of one IOReport channel: (state name, time in state).
pub type Residencies = Vec<(String, i64)>;

fn is_idle_state(name: &str) -> bool {
    matches!(name, "IDLE" | "DOWN" | "OFF") || name.starts_with("IDLE")
}

/// Residency-weighted clock of the active states, and the share of time active (0-100).
/// The active states are listed in the same order as the frequency table.
pub fn weighted_speed(res: &Residencies, freqs_mhz: &[u32]) -> (u32, f32) {
    let Some(offset) = res.iter().position(|(n, _)| !is_idle_state(n)) else {
        return (0, 0.0);
    };
    let total: f64 = res.iter().map(|(_, t)| *t as f64).sum();
    let active: f64 = res[offset..].iter().map(|(_, t)| *t as f64).sum();
    if total <= 0.0 || active <= 0.0 {
        return (0, 0.0);
    }
    let mut mhz = 0.0;
    for (i, (_, t)) in res[offset..].iter().enumerate() {
        let Some(f) = freqs_mhz.get(i) else { break };
        mhz += (*t as f64 / active) * *f as f64;
    }
    (mhz.round() as u32, (active / total * 100.0) as f32)
}

/// A `voltage-states*-sram` table: 8-byte entries, the first 4 bytes the frequency (little-endian).
/// M1-M3 store Hz, M4 stores kHz.
pub fn parse_freq_table(bytes: &[u8]) -> Vec<u32> {
    bytes
        .chunks_exact(8)
        .map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]))
        .filter(|&v| v > 0)
        .map(|v| {
            if v > 10_000_000 {
                v / 1_000_000
            } else {
                v / 1_000
            }
        })
        .collect()
}

/// A readable name for a raw sensor name (`PMU tdie3` -> `CPU die 3`).
pub fn sensor_label(raw: &str) -> String {
    let lower = raw.to_lowercase();
    let num: String = raw
        .chars()
        .rev()
        .take_while(|c| c.is_ascii_digit())
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    let n = if num.is_empty() {
        String::new()
    } else {
        format!(" {num}")
    };
    let second = if lower.starts_with("pmu2") {
        " (die 2)"
    } else {
        ""
    };
    if lower.contains("tdie") {
        format!("CPU die{n}{second}")
    } else if lower.contains("tdev") {
        format!("Chip sensor{n}{second}")
    } else if lower.starts_with("pacc") {
        format!("Performance cores{n}")
    } else if lower.starts_with("eacc") {
        format!("Efficiency cores{n}")
    } else if lower.starts_with("gpu") {
        format!("GPU{n}")
    } else if lower.starts_with("nand") {
        "SSD".into()
    } else if lower.contains("battery") {
        "Battery".into()
    } else {
        raw.to_string()
    }
}

/// CPU temperature from the sensor list: the average of the CPU die sensors.
pub fn cpu_celsius(sensors: &[Sensor]) -> Option<f64> {
    let cpu: Vec<f64> = sensors
        .iter()
        .filter(|s| {
            let n = s.name.to_lowercase();
            n.contains("tdie")
                || n.starts_with("pacc")
                || n.starts_with("eacc")
                || n.contains("cpu")
        })
        .map(|s| s.celsius)
        .collect();
    (!cpu.is_empty()).then(|| cpu.iter().sum::<f64>() / cpu.len() as f64)
}

/// Cluster/core kind from an IOReport channel name (`ECPU`, `PCPU1`, `ECPU0`, `PCPU12`...).
pub fn channel_kind(name: &str) -> Option<&'static str> {
    if name.starts_with("ECPU") {
        Some("efficiency")
    } else if name.starts_with("PCPU") || name.starts_with("MCPU") {
        Some("performance")
    } else {
        None
    }
}

#[cfg(target_os = "macos")]
pub fn read(window: std::time::Duration) -> Option<HwReading> {
    ffi::read(window)
}

#[cfg(not(target_os = "macos"))]
pub fn read(_window: std::time::Duration) -> Option<HwReading> {
    None
}

/// What the whole computer draws, from the battery gauge's power telemetry (laptops).
#[cfg(target_os = "macos")]
pub fn battery_telemetry(on_ac: bool) -> crate::power_draw::PowerDraw {
    ffi::battery_telemetry(on_ac)
}

#[cfg(not(target_os = "macos"))]
pub fn battery_telemetry(_on_ac: bool) -> crate::power_draw::PowerDraw {
    crate::power_draw::PowerDraw::default()
}

#[cfg(target_os = "macos")]
mod ffi {
    #![allow(non_upper_case_globals, non_camel_case_types)]
    use super::*;
    use std::ffi::{c_char, c_void, CStr, CString};
    use std::ptr::null;

    type CFTypeRef = *const c_void;
    type CFStringRef = *const c_void;
    type CFDictionaryRef = *const c_void;
    type CFMutableDictionaryRef = *mut c_void;
    type CFArrayRef = *const c_void;
    type CFAllocatorRef = *const c_void;
    type CFIndex = isize;
    type io_object_t = u32;
    type kern_return_t = i32;

    const kCFStringEncodingUTF8: u32 = 0x0800_0100;
    const kCFNumberSInt32Type: CFIndex = 3;
    const kCFNumberSInt64Type: CFIndex = 4;
    const kIOHIDEventTypeTemperature: i64 = 15;

    #[repr(C)]
    struct CFDictionaryCallBacks([usize; 6]);

    #[link(name = "CoreFoundation", kind = "framework")]
    extern "C" {
        static kCFTypeDictionaryKeyCallBacks: CFDictionaryCallBacks;
        static kCFTypeDictionaryValueCallBacks: CFDictionaryCallBacks;
        fn CFRelease(cf: CFTypeRef);
        fn CFStringCreateWithCString(
            alloc: CFAllocatorRef,
            s: *const c_char,
            enc: u32,
        ) -> CFStringRef;
        fn CFStringGetCString(s: CFStringRef, buf: *mut c_char, size: CFIndex, enc: u32) -> u8;
        fn CFDictionaryCreate(
            alloc: CFAllocatorRef,
            keys: *const CFTypeRef,
            values: *const CFTypeRef,
            n: CFIndex,
            kcb: *const CFDictionaryCallBacks,
            vcb: *const CFDictionaryCallBacks,
        ) -> CFDictionaryRef;
        fn CFDictionaryCreateMutableCopy(
            alloc: CFAllocatorRef,
            cap: CFIndex,
            dict: CFDictionaryRef,
        ) -> CFMutableDictionaryRef;
        fn CFDictionaryGetCount(dict: CFDictionaryRef) -> CFIndex;
        fn CFDictionaryGetValue(dict: CFDictionaryRef, key: CFTypeRef) -> CFTypeRef;
        fn CFArrayGetCount(a: CFArrayRef) -> CFIndex;
        fn CFArrayGetValueAtIndex(a: CFArrayRef, i: CFIndex) -> CFTypeRef;
        fn CFNumberCreate(alloc: CFAllocatorRef, kind: CFIndex, value: *const c_void) -> CFTypeRef;
        fn CFNumberGetValue(n: CFTypeRef, kind: CFIndex, value: *mut c_void) -> u8;
        fn CFNumberGetTypeID() -> usize;
        fn CFDictionaryGetTypeID() -> usize;
        fn CFGetTypeID(cf: CFTypeRef) -> usize;
        fn CFDataGetTypeID() -> usize;
        fn CFDataGetLength(d: CFTypeRef) -> CFIndex;
        fn CFDataGetBytePtr(d: CFTypeRef) -> *const u8;
    }

    #[link(name = "IOKit", kind = "framework")]
    extern "C" {
        fn IOServiceMatching(name: *const c_char) -> CFMutableDictionaryRef;
        fn IOServiceGetMatchingServices(
            port: u32,
            matching: CFDictionaryRef,
            it: *mut io_object_t,
        ) -> kern_return_t;
        fn IOServiceGetMatchingService(port: u32, matching: CFDictionaryRef) -> io_object_t;
        fn IOIteratorNext(it: io_object_t) -> io_object_t;
        fn IORegistryEntryGetName(entry: io_object_t, name: *mut c_char) -> kern_return_t;
        fn IORegistryEntryCreateCFProperty(
            entry: io_object_t,
            key: CFStringRef,
            alloc: CFAllocatorRef,
            options: u32,
        ) -> CFTypeRef;
        fn IOObjectRelease(o: io_object_t) -> kern_return_t;

        fn IOHIDEventSystemClientCreate(alloc: CFAllocatorRef) -> CFTypeRef;
        fn IOHIDEventSystemClientSetMatching(client: CFTypeRef, matching: CFDictionaryRef) -> i32;
        fn IOHIDEventSystemClientCopyServices(client: CFTypeRef) -> CFArrayRef;
        fn IOHIDServiceClientCopyProperty(service: CFTypeRef, key: CFStringRef) -> CFTypeRef;
        fn IOHIDServiceClientCopyEvent(
            service: CFTypeRef,
            kind: i64,
            options: i32,
            timestamp: i64,
        ) -> CFTypeRef;
        fn IOHIDEventGetFloatValue(event: CFTypeRef, field: i64) -> f64;
    }

    #[link(name = "IOReport", kind = "dylib")]
    extern "C" {
        fn IOReportCopyChannelsInGroup(
            group: CFStringRef,
            subgroup: CFStringRef,
            a: u64,
            b: u64,
            c: u64,
        ) -> CFDictionaryRef;
        fn IOReportMergeChannels(a: CFDictionaryRef, b: CFDictionaryRef, nil: CFTypeRef);
        fn IOReportCreateSubscription(
            a: *const c_void,
            desired: CFMutableDictionaryRef,
            subbed: *mut CFMutableDictionaryRef,
            id: u64,
            b: CFTypeRef,
        ) -> CFTypeRef;
        fn IOReportCreateSamples(
            sub: CFTypeRef,
            channels: CFMutableDictionaryRef,
            a: CFTypeRef,
        ) -> CFDictionaryRef;
        fn IOReportCreateSamplesDelta(
            a: CFDictionaryRef,
            b: CFDictionaryRef,
            c: CFTypeRef,
        ) -> CFDictionaryRef;
        fn IOReportChannelGetGroup(ch: CFDictionaryRef) -> CFStringRef;
        fn IOReportChannelGetSubGroup(ch: CFDictionaryRef) -> CFStringRef;
        fn IOReportChannelGetUnitLabel(ch: CFDictionaryRef) -> CFStringRef;
        fn IOReportSimpleGetIntegerValue(ch: CFDictionaryRef, index: *mut i32) -> i64;
        fn IOReportChannelGetChannelName(ch: CFDictionaryRef) -> CFStringRef;
        fn IOReportStateGetCount(ch: CFDictionaryRef) -> i32;
        fn IOReportStateGetNameForIndex(ch: CFDictionaryRef, i: i32) -> CFStringRef;
        fn IOReportStateGetResidency(ch: CFDictionaryRef, i: i32) -> i64;
    }

    /// An owned CF object, released on drop.
    struct Owned(CFTypeRef);
    impl Drop for Owned {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: we hold one reference from a Create/Copy call.
                unsafe { CFRelease(self.0) }
            }
        }
    }

    fn cfstr(s: &str) -> Owned {
        let c = CString::new(s).unwrap_or_default();
        // SAFETY: valid NUL-terminated string.
        Owned(unsafe { CFStringCreateWithCString(null(), c.as_ptr(), kCFStringEncodingUTF8) })
    }

    fn to_string(s: CFStringRef) -> String {
        if s.is_null() {
            return String::new();
        }
        let mut buf = [0 as c_char; 256];
        // SAFETY: buffer size passed; the string is NUL-terminated on success.
        unsafe {
            if CFStringGetCString(
                s,
                buf.as_mut_ptr(),
                buf.len() as CFIndex,
                kCFStringEncodingUTF8,
            ) == 0
            {
                return String::new();
            }
            CStr::from_ptr(buf.as_ptr()).to_string_lossy().into_owned()
        }
    }

    /// The `pmgr` frequency tables: (efficiency MHz, performance MHz).
    fn freq_tables() -> (Vec<u32>, Vec<u32>) {
        let mut out = (Vec::new(), Vec::new());
        // SAFETY: standard I/O Registry iteration; every object is released.
        unsafe {
            let matching = IOServiceMatching(c"AppleARMIODevice".as_ptr());
            let mut it: io_object_t = 0;
            if IOServiceGetMatchingServices(0, matching, &mut it) != 0 {
                return out;
            }
            loop {
                let entry = IOIteratorNext(it);
                if entry == 0 {
                    break;
                }
                let mut name = [0 as c_char; 128];
                IORegistryEntryGetName(entry, name.as_mut_ptr());
                if CStr::from_ptr(name.as_ptr()).to_bytes() == b"pmgr" {
                    let read = |key: &str| -> Vec<u32> {
                        let k = cfstr(key);
                        let data = Owned(IORegistryEntryCreateCFProperty(entry, k.0, null(), 0));
                        if data.0.is_null() || CFGetTypeID(data.0) != CFDataGetTypeID() {
                            return Vec::new();
                        }
                        let bytes = std::slice::from_raw_parts(
                            CFDataGetBytePtr(data.0),
                            CFDataGetLength(data.0) as usize,
                        );
                        parse_freq_table(bytes)
                    };
                    out = (read("voltage-states1-sram"), read("voltage-states5-sram"));
                }
                IOObjectRelease(entry);
            }
            IOObjectRelease(it);
        }
        out
    }

    /// One IOReport sample over `window`.
    #[derive(Default)]
    struct Sample {
        /// CPU residencies per channel: (subgroup, channel, residencies).
        residencies: Vec<(String, String, Residencies)>,
        /// "Energy Model" channels: (channel, unit, energy used during the window).
        energies: Vec<(String, String, i64)>,
        /// The measured window, which can run longer than requested.
        seconds: f64,
    }

    fn sample(window: std::time::Duration) -> Sample {
        let mut out = Sample::default();
        // SAFETY: IOReport calls as used by macmon; every Create/Copy result is wrapped in Owned.
        unsafe {
            let group = cfstr("CPU Stats");
            let cores = Owned(IOReportCopyChannelsInGroup(
                group.0,
                cfstr("CPU Core Performance States").0,
                0,
                0,
                0,
            ));
            let complexes = Owned(IOReportCopyChannelsInGroup(
                group.0,
                cfstr("CPU Complex Performance States").0,
                0,
                0,
                0,
            ));
            if cores.0.is_null() || complexes.0.is_null() {
                return out;
            }
            IOReportMergeChannels(cores.0, complexes.0, null());
            // Energy per component; absent on Intel Macs and in some VMs, which only lose power.
            let energy = Owned(IOReportCopyChannelsInGroup(
                cfstr("Energy Model").0,
                null(),
                0,
                0,
                0,
            ));
            if !energy.0.is_null() {
                IOReportMergeChannels(cores.0, energy.0, null());
            }
            let channels = Owned(CFDictionaryCreateMutableCopy(
                null(),
                CFDictionaryGetCount(cores.0),
                cores.0,
            ));
            let mut subbed: CFMutableDictionaryRef = std::ptr::null_mut();
            let sub = Owned(IOReportCreateSubscription(
                null(),
                channels.0 as CFMutableDictionaryRef,
                &mut subbed,
                0,
                null(),
            ));
            let _subbed = Owned(subbed as CFTypeRef);
            if sub.0.is_null() {
                return out;
            }
            let a = Owned(IOReportCreateSamples(
                sub.0,
                channels.0 as CFMutableDictionaryRef,
                null(),
            ));
            let started = std::time::Instant::now();
            std::thread::sleep(window);
            let b = Owned(IOReportCreateSamples(
                sub.0,
                channels.0 as CFMutableDictionaryRef,
                null(),
            ));
            out.seconds = started.elapsed().as_secs_f64();
            if a.0.is_null() || b.0.is_null() {
                return out;
            }
            let delta = Owned(IOReportCreateSamplesDelta(a.0, b.0, null()));
            if delta.0.is_null() {
                return out;
            }
            let key = cfstr("IOReportChannels");
            let items = CFDictionaryGetValue(delta.0, key.0);
            if items.is_null() {
                return out;
            }
            for i in 0..CFArrayGetCount(items) {
                let ch = CFArrayGetValueAtIndex(items, i);
                let name = to_string(IOReportChannelGetChannelName(ch));
                if to_string(IOReportChannelGetGroup(ch)) == "Energy Model" {
                    let unit = to_string(IOReportChannelGetUnitLabel(ch));
                    out.energies.push((
                        name,
                        unit,
                        IOReportSimpleGetIntegerValue(ch, std::ptr::null_mut()),
                    ));
                    continue;
                }
                let subgroup = to_string(IOReportChannelGetSubGroup(ch));
                let res: Residencies = (0..IOReportStateGetCount(ch))
                    .map(|s| {
                        (
                            to_string(IOReportStateGetNameForIndex(ch, s)),
                            IOReportStateGetResidency(ch, s),
                        )
                    })
                    .collect();
                out.residencies.push((subgroup, name, res));
            }
        }
        out
    }

    fn temperatures() -> Vec<Sensor> {
        let mut out = Vec::new();
        // SAFETY: HID event system client calls as used by Stats; results released via Owned.
        unsafe {
            let (page, usage) = (0xff00i32, 5i32);
            let keys = [cfstr("PrimaryUsagePage"), cfstr("PrimaryUsage")];
            let vals = [
                Owned(CFNumberCreate(
                    null(),
                    kCFNumberSInt32Type,
                    &page as *const i32 as *const c_void,
                )),
                Owned(CFNumberCreate(
                    null(),
                    kCFNumberSInt32Type,
                    &usage as *const i32 as *const c_void,
                )),
            ];
            let k: Vec<CFTypeRef> = keys.iter().map(|o| o.0).collect();
            let v: Vec<CFTypeRef> = vals.iter().map(|o| o.0).collect();
            let matching = Owned(CFDictionaryCreate(
                null(),
                k.as_ptr(),
                v.as_ptr(),
                2,
                &kCFTypeDictionaryKeyCallBacks,
                &kCFTypeDictionaryValueCallBacks,
            ));
            let client = Owned(IOHIDEventSystemClientCreate(null()));
            if client.0.is_null() {
                return out;
            }
            IOHIDEventSystemClientSetMatching(client.0, matching.0);
            let services = Owned(IOHIDEventSystemClientCopyServices(client.0));
            if services.0.is_null() {
                return out;
            }
            let product = cfstr("Product");
            for i in 0..CFArrayGetCount(services.0) {
                let service = CFArrayGetValueAtIndex(services.0, i);
                let name = Owned(IOHIDServiceClientCopyProperty(service, product.0));
                let event = Owned(IOHIDServiceClientCopyEvent(
                    service,
                    kIOHIDEventTypeTemperature,
                    0,
                    0,
                ));
                if name.0.is_null() || event.0.is_null() {
                    continue;
                }
                let celsius = IOHIDEventGetFloatValue(event.0, kIOHIDEventTypeTemperature << 16);
                // Unplugged or idle sensors report 0 or nonsense.
                if celsius > 1.0 && celsius < 150.0 {
                    out.push(Sensor {
                        name: to_string(name.0),
                        celsius: (celsius * 10.0).round() / 10.0,
                    });
                }
            }
        }
        out.sort_by(|a, b| a.name.cmp(&b.name));
        out.dedup_by(|a, b| a.name == b.name);
        out
    }

    /// A number from a CF dictionary, as i64 (the battery gauge keeps signed values in unsigned fields).
    unsafe fn dict_i64(dict: CFDictionaryRef, key: &str) -> Option<i64> {
        let k = cfstr(key);
        let value = CFDictionaryGetValue(dict, k.0);
        if value.is_null() || CFGetTypeID(value) != CFNumberGetTypeID() {
            return None;
        }
        let mut out: i64 = 0;
        (CFNumberGetValue(
            value,
            kCFNumberSInt64Type,
            &mut out as *mut i64 as *mut c_void,
        ) != 0)
            .then_some(out)
    }

    pub fn battery_telemetry(on_ac: bool) -> crate::power_draw::PowerDraw {
        // SAFETY: one matching service, released; the property is an owned copy.
        unsafe {
            let service =
                IOServiceGetMatchingService(0, IOServiceMatching(c"AppleSmartBattery".as_ptr()));
            if service == 0 {
                return Default::default();
            }
            let key = cfstr("PowerTelemetryData");
            let data = Owned(IORegistryEntryCreateCFProperty(service, key.0, null(), 0));
            IOObjectRelease(service);
            if data.0.is_null() || CFGetTypeID(data.0) != CFDictionaryGetTypeID() {
                return Default::default();
            }
            crate::power_draw::apple_telemetry(
                dict_i64(data.0, "SystemLoad"),
                dict_i64(data.0, "SystemPowerIn"),
                dict_i64(data.0, "BatteryPower"),
                on_ac,
            )
        }
    }

    pub fn read(window: std::time::Duration) -> Option<HwReading> {
        let (e_freqs, p_freqs) = freq_tables();
        let mut reading = HwReading {
            sensors: temperatures(),
            ..Default::default()
        };
        let sample = sample(window);
        reading.power = crate::power_draw::apple_components(&sample.energies, sample.seconds);
        if !e_freqs.is_empty() && !p_freqs.is_empty() {
            let (mut e_clusters, mut p_clusters) = (0, 0);
            for (subgroup, name, res) in sample.residencies {
                let Some(kind) = channel_kind(&name) else {
                    continue;
                };
                let freqs = if kind == "efficiency" {
                    &e_freqs
                } else {
                    &p_freqs
                };
                let (mhz, active_pct) = weighted_speed(&res, freqs);
                if subgroup == "CPU Complex Performance States" {
                    let n = if kind == "efficiency" {
                        e_clusters += 1;
                        e_clusters
                    } else {
                        p_clusters += 1;
                        p_clusters
                    };
                    let label = if kind == "efficiency" {
                        "Efficiency cluster"
                    } else {
                        "Performance cluster"
                    };
                    reading.clusters.push(ClusterSpeed {
                        name: format!("{label} {n}"),
                        kind: kind.into(),
                        mhz,
                        max_mhz: freqs.iter().copied().max().unwrap_or(0),
                        active_pct,
                    });
                } else if subgroup == "CPU Core Performance States" {
                    reading.cores.push(CoreSpeed {
                        name: name.clone(),
                        kind: kind.into(),
                        mhz,
                        active_pct,
                    });
                }
            }
            // Short core names in a stable order: E1..En, then P1..Pn.
            reading
                .cores
                .sort_by(|a, b| a.kind.cmp(&b.kind).then(a.name.cmp(&b.name)));
            let (mut e, mut p) = (0, 0);
            for c in reading.cores.iter_mut() {
                c.name = if c.kind == "efficiency" {
                    e += 1;
                    format!("E{e}")
                } else {
                    p += 1;
                    format!("P{p}")
                };
            }
            // Single-cluster chips: drop the number.
            for kind in ["efficiency", "performance"] {
                if reading.clusters.iter().filter(|c| c.kind == kind).count() == 1 {
                    if let Some(c) = reading.clusters.iter_mut().find(|c| c.kind == kind) {
                        c.name = if kind == "efficiency" {
                            "Efficiency cores".into()
                        } else {
                            "Performance cores".into()
                        };
                    }
                }
            }
        }
        (!reading.clusters.is_empty() || !reading.sensors.is_empty() || !reading.power.is_empty())
            .then_some(reading)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn weighted_speed_uses_active_states_only() {
        let res: Residencies = vec![
            ("IDLE".into(), 500),
            ("V0P5".into(), 250),
            ("V1P0".into(), 250),
        ];
        let (mhz, active) = weighted_speed(&res, &[1000, 2000]);
        assert_eq!(mhz, 1500);
        assert!((active - 50.0).abs() < 0.01);
        assert_eq!(
            weighted_speed(&vec![("IDLE".into(), 10)], &[1000]),
            (0, 0.0)
        );
    }

    #[test]
    fn freq_table_units() {
        let mut hz = Vec::new();
        for f in [600_000_000u32, 0, 3_504_000_000u32] {
            hz.extend_from_slice(&f.to_le_bytes());
            hz.extend_from_slice(&800u32.to_le_bytes());
        }
        assert_eq!(parse_freq_table(&hz), vec![600, 3504]);
        let mut khz = Vec::new();
        khz.extend_from_slice(&4_512_000u32.to_le_bytes());
        khz.extend_from_slice(&0u32.to_le_bytes());
        assert_eq!(parse_freq_table(&khz), vec![4512]);
    }

    #[test]
    fn sensor_labels() {
        assert_eq!(sensor_label("PMU tdie3"), "CPU die 3");
        assert_eq!(sensor_label("PMU2 tdev10"), "Chip sensor 10 (die 2)");
        assert_eq!(sensor_label("NAND CH0 temp"), "SSD");
        assert_eq!(sensor_label("gas gauge battery"), "Battery");
        assert_eq!(sensor_label("pACC MTR Temp Sensor2"), "Performance cores 2");
    }

    #[test]
    fn cpu_temperature_averages_die_sensors() {
        let s = |n: &str, c: f64| Sensor {
            name: n.into(),
            celsius: c,
        };
        assert_eq!(
            cpu_celsius(&[
                s("PMU tdie1", 40.0),
                s("PMU tdie2", 50.0),
                s("NAND CH0 temp", 30.0)
            ]),
            Some(45.0)
        );
        assert_eq!(cpu_celsius(&[s("gas gauge battery", 30.0)]), None);
    }

    /// Reads this Mac's real sensors (prints them); on Apple silicon, expects clusters and temperatures.
    #[cfg(target_os = "macos")]
    #[test]
    fn live_read() {
        let r = read(std::time::Duration::from_millis(300));
        eprintln!("{r:#?}");
        // CI's macOS runners are virtual machines: no sensors or energy counters to read.
        let virtual_machine = std::process::Command::new("/usr/sbin/sysctl")
            .args(["-n", "kern.hv_vmm_present"])
            .output()
            .is_ok_and(|o| String::from_utf8_lossy(&o.stdout).trim() == "1");
        if std::env::consts::ARCH == "aarch64" && !virtual_machine {
            let r = r.expect("Apple silicon should report something");
            assert!(!r.clusters.is_empty(), "no clusters");
            assert!(!r.sensors.is_empty(), "no sensors");
            eprintln!("CPU {:?} °C", cpu_celsius(&r.sensors));
            assert!(
                r.power.iter().any(|c| c.name == "CPU"),
                "no CPU power: {:?}",
                r.power
            );
        }
        eprintln!("{:#?}", battery_telemetry(true));
    }
}
