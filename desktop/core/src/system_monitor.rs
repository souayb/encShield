use serde::Serialize;
use sysinfo::{Disks, Pid, ProcessesToUpdate, System};

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DiskSnapshot {
    pub name: String,
    pub mount_point: String,
    pub total_bytes: u64,
    pub available_bytes: u64,
    pub file_system: String,
    pub is_removable: bool,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProcessSnapshot {
    pub pid: u32,
    pub name: String,
    /// Share of one core, as sysinfo reports it (can exceed 100 on
    /// multi-core machines); divide by `perCoreUsagePercent.length` for a
    /// whole-machine percentage.
    pub cpu_usage_percent: f32,
    pub memory_bytes: u64,
    pub exe_path: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SystemSnapshot {
    pub host_name: Option<String>,
    pub os_version: Option<String>,
    pub uptime_seconds: u64,
    pub cpu_brand: String,
    pub cpu_usage_percent: f32,
    pub per_core_usage_percent: Vec<f32>,
    pub total_memory_bytes: u64,
    pub used_memory_bytes: u64,
    pub total_swap_bytes: u64,
    pub used_swap_bytes: u64,
    pub disks: Vec<DiskSnapshot>,
    pub process_count: usize,
    /// Every process (heaviest memory users first), capped only on extreme machines.
    pub top_processes: Vec<ProcessSnapshot>,
}

/// Safety cap only: the page sorts and filters the whole list itself, so normally every process is sent.
const TOP_PROCESS_COUNT: usize = 5000;

/// Long-lived sampler. CPU usage is a delta between two refreshes, so keeping
/// one `System` alive across polls gives accurate numbers on every call
/// without sleeping — the poll interval itself is the sampling window.
pub struct SystemMonitor {
    sys: System,
}

impl Default for SystemMonitor {
    fn default() -> Self {
        Self::new()
    }
}

impl SystemMonitor {
    pub fn new() -> Self {
        let mut sys = System::new_all();
        // Prime the CPU counters so the very first snapshot isn't all zeros.
        std::thread::sleep(sysinfo::MINIMUM_CPU_UPDATE_INTERVAL);
        sys.refresh_cpu_usage();
        sys.refresh_processes(ProcessesToUpdate::All, true);
        Self { sys }
    }

    pub fn snapshot(&mut self) -> SystemSnapshot {
        self.sys.refresh_cpu_usage();
        self.sys.refresh_memory();
        self.sys.refresh_processes(ProcessesToUpdate::All, true);
        build_snapshot(&self.sys)
    }

    /// Terminates a process. Refuses the app's own process and the Windows
    /// pseudo-processes (Idle = 0, System = 4), which can't be killed anyway
    /// and whose "success" would just be confusing.
    pub fn kill_process(&mut self, pid: u32) -> Result<(), String> {
        if pid == std::process::id() {
            return Err("Refusing to end this app's own process".into());
        }
        if pid <= 4 {
            return Err("Refusing to end a core operating system process".into());
        }
        let target = Pid::from_u32(pid);
        self.sys
            .refresh_processes(ProcessesToUpdate::Some(&[target]), true);
        let process = self
            .sys
            .process(target)
            .ok_or_else(|| format!("No running process with PID {pid}"))?;
        if process.kill() {
            Ok(())
        } else {
            Err(format!(
                "Could not end {} (PID {pid}). It may be protected or require administrator rights.",
                process.name().to_string_lossy()
            ))
        }
    }
}

/// One-off snapshot (samples CPU over sysinfo's minimum interval). Prefer a
/// long-lived `SystemMonitor` when polling.
pub fn get_system_snapshot() -> SystemSnapshot {
    build_snapshot(&SystemMonitor::new().sys)
}

fn build_snapshot(sys: &System) -> SystemSnapshot {
    let disks = Disks::new_with_refreshed_list();

    let mut processes: Vec<ProcessSnapshot> = sys
        .processes()
        .values()
        .map(|p| ProcessSnapshot {
            pid: p.pid().as_u32(),
            name: p.name().to_string_lossy().to_string(),
            cpu_usage_percent: p.cpu_usage(),
            memory_bytes: p.memory(),
            exe_path: p.exe().map(|e| e.to_string_lossy().to_string()),
        })
        .collect();
    let process_count = processes.len();
    processes.sort_by(|a, b| b.memory_bytes.cmp(&a.memory_bytes));
    processes.truncate(TOP_PROCESS_COUNT);

    SystemSnapshot {
        host_name: System::host_name(),
        os_version: System::long_os_version(),
        uptime_seconds: System::uptime(),
        cpu_brand: sys
            .cpus()
            .first()
            .map(|c| c.brand().trim().to_string())
            .unwrap_or_default(),
        cpu_usage_percent: sys.global_cpu_usage(),
        per_core_usage_percent: sys.cpus().iter().map(|c| c.cpu_usage()).collect(),
        total_memory_bytes: sys.total_memory(),
        used_memory_bytes: sys.used_memory(),
        total_swap_bytes: sys.total_swap(),
        used_swap_bytes: sys.used_swap(),
        disks: disks
            .iter()
            .map(|d| DiskSnapshot {
                name: d.name().to_string_lossy().to_string(),
                mount_point: d.mount_point().to_string_lossy().to_string(),
                total_bytes: d.total_space(),
                available_bytes: d.available_space(),
                file_system: d.file_system().to_string_lossy().to_string(),
                is_removable: d.is_removable(),
            })
            .collect(),
        process_count,
        top_processes: processes,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reports_nonzero_total_memory_on_a_real_machine() {
        let snapshot = get_system_snapshot();
        assert!(snapshot.total_memory_bytes > 0);
        assert!(snapshot.used_memory_bytes <= snapshot.total_memory_bytes);
    }

    #[test]
    fn reports_at_least_one_cpu_core() {
        let snapshot = get_system_snapshot();
        assert!(!snapshot.per_core_usage_percent.is_empty());
    }

    #[test]
    fn caps_top_processes_at_the_configured_limit() {
        let snapshot = get_system_snapshot();
        assert!(snapshot.top_processes.len() <= TOP_PROCESS_COUNT);
        assert!(snapshot.process_count >= snapshot.top_processes.len());
    }

    #[test]
    fn repeated_snapshots_from_one_monitor_work() {
        let mut monitor = SystemMonitor::new();
        let first = monitor.snapshot();
        let second = monitor.snapshot();
        assert_eq!(
            first.per_core_usage_percent.len(),
            second.per_core_usage_percent.len()
        );
    }

    #[test]
    fn refuses_to_kill_itself_or_os_pseudo_processes() {
        let mut monitor = SystemMonitor::new();
        assert!(monitor.kill_process(std::process::id()).is_err());
        assert!(monitor.kill_process(4).is_err());
        assert!(monitor.kill_process(0).is_err());
    }
}
