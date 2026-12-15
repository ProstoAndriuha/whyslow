use std::fs;

use crate::model::CpuMetrics;

#[derive(Debug, Default, Clone)]
pub struct CpuRaw {
    pub user: u64,
    pub nice: u64,
    pub system: u64,
    pub idle: u64,
    pub iowait: u64,
    pub irq: u64,
    pub softirq: u64,
    pub steal: u64,
}

impl CpuRaw {
    fn total(&self) -> u64 {
        self.user
            + self.nice
            + self.system
            + self.idle
            + self.iowait
            + self.irq
            + self.softirq
            + self.steal
    }
}

pub fn read_cpu_raw() -> CpuRaw {
    let content = fs::read_to_string("/proc/stat").unwrap_or_default();
    parse_proc_stat(&content)
}

pub fn parse_proc_stat(content: &str) -> CpuRaw {
    for line in content.lines() {
        if let Some(rest) = line.strip_prefix("cpu ") {
            let nums: Vec<u64> = rest
                .split_whitespace()
                .filter_map(|s| s.parse::<u64>().ok())
                .collect();
            return CpuRaw {
                user: *nums.first().unwrap_or(&0),
                nice: *nums.get(1).unwrap_or(&0),
                system: *nums.get(2).unwrap_or(&0),
                idle: *nums.get(3).unwrap_or(&0),
                iowait: *nums.get(4).unwrap_or(&0),
                irq: *nums.get(5).unwrap_or(&0),
                softirq: *nums.get(6).unwrap_or(&0),
                steal: *nums.get(7).unwrap_or(&0),
            };
        }
    }
    CpuRaw::default()
}

pub fn compute_cpu(before: &CpuRaw, after: &CpuRaw) -> CpuMetrics {
    let d_user = after.user.saturating_sub(before.user) + after.nice.saturating_sub(before.nice);
    let d_sys = after.system.saturating_sub(before.system);
    let d_idle = after.idle.saturating_sub(before.idle);
    let d_iowait = after.iowait.saturating_sub(before.iowait);
    let d_irq = after.irq.saturating_sub(before.irq) + after.softirq.saturating_sub(before.softirq);
    let d_steal = after.steal.saturating_sub(before.steal);
    let d_total = after.total().saturating_sub(before.total()).max(1) as f64;

    let (load_1m, load_5m, load_15m, runnable_tasks) = read_loadavg();

    CpuMetrics {
        user_pct: (d_user as f64 / d_total) * 100.0,
        system_pct: (d_sys as f64 / d_total) * 100.0,
        iowait_pct: (d_iowait as f64 / d_total) * 100.0,
        steal_pct: (d_steal as f64 / d_total) * 100.0,
        irq_pct: (d_irq as f64 / d_total) * 100.0,
        idle_pct: (d_idle as f64 / d_total) * 100.0,
        load_1m,
        load_5m,
        load_15m,
        runnable_tasks,
    }
}

fn read_loadavg() -> (f64, f64, f64, u64) {
    let content = fs::read_to_string("/proc/loadavg").unwrap_or_default();
    let parts: Vec<&str> = content.split_whitespace().collect();
    let l1 = parts.first().and_then(|s| s.parse().ok()).unwrap_or(0.0);
    let l5 = parts.get(1).and_then(|s| s.parse().ok()).unwrap_or(0.0);
    let l15 = parts.get(2).and_then(|s| s.parse().ok()).unwrap_or(0.0);
    let runnable = parts
        .get(3)
        .and_then(|s| s.split('/').next())
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    (l1, l5, l15, runnable)
}

pub fn cpu_count() -> usize {
    std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
}

pub fn read_hostname() -> String {
    fs::read_to_string("/proc/sys/kernel/hostname")
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| "unknown".to_string())
}

pub fn read_kernel_release() -> String {
    fs::read_to_string("/proc/sys/kernel/osrelease")
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| "unknown".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_proc_stat_steal() {
        let sample = "cpu  100 10 50 700 40 5 5 90 0 0\ncpu0 50 5 25 350 20 2 3 45 0 0\n";
        let raw = parse_proc_stat(sample);
        assert_eq!(raw.user, 100);
        assert_eq!(raw.iowait, 40);
        assert_eq!(raw.steal, 90);
    }
}
