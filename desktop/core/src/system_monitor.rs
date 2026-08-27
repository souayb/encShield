use serde::Serialize;
use sysinfo::{Disks, System};

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DiskSnapshot {
    pub name: String,
    pub mount_point: String,
    pub total_bytes: u64,
    pub available_bytes: u64,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProcessSnapshot {
    pub pid: u32,
    pub name: String,
    pub cpu_usage_percent: f32,
    pub memory_bytes: u64,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SystemSnapshot {
    pub cpu_usage_percent: f32,
    pub per_core_usage_percent: Vec<f32>,
    pub total_memory_bytes: u64,
    pub used_memory_bytes: u64,
    pub total_swap_bytes: u64,
    pub used_swap_bytes: u64,
    pub disks: Vec<DiskSnapshot>,
    /// Top processes by memory usage, capped to keep the payload small.
    pub top_processes: Vec<ProcessSnapshot>,
}

const TOP_PROCESS_COUNT: usize = 25;

pub fn get_system_snapshot() -> SystemSnapshot {
    let mut sys = System::new_all();
    // CPU usage requires two samples separated by sysinfo's minimum interval
    // to be meaningful; a single refresh_all() reports 0% for every process/core.
    sys.refresh_all();
    std::thread::sleep(sysinfo::MINIMUM_CPU_UPDATE_INTERVAL);
    sys.refresh_cpu_usage();
    sys.refresh_processes(sysinfo::ProcessesToUpdate::All, true);

    let disks = Disks::new_with_refreshed_list();

    let mut processes: Vec<ProcessSnapshot> = sys
        .processes()
        .values()
        .map(|p| ProcessSnapshot {
            pid: p.pid().as_u32(),
            name: p.name().to_string_lossy().to_string(),
            cpu_usage_percent: p.cpu_usage(),
            memory_bytes: p.memory(),
        })
        .collect();
    processes.sort_by(|a, b| b.memory_bytes.cmp(&a.memory_bytes));
    processes.truncate(TOP_PROCESS_COUNT);

    SystemSnapshot {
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
            })
            .collect(),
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
    }
}
