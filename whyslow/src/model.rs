use serde::Serialize;
use whyslow_common::HIST_BUCKETS;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
#[allow(dead_code)]
pub enum Severity {
    Ok,
    Info,
    Warn,
    Critical,
}

impl Severity {
    pub fn label(&self) -> &'static str {
        match self {
            Severity::Ok => "OK",
            Severity::Info => "INFO",
            Severity::Warn => "WARN",
            Severity::Critical => "CRITICAL",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    pub severity: Severity,
    pub category: String,
    pub title: String,
    pub evidence: Vec<String>,
    pub culprits: Vec<String>,
    pub action: String,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct HostInfo {
    pub hostname: String,
    pub kernel_release: String,
    pub cpu_cores: usize,
    pub mem_total_mb: u64,
    pub btf_available: bool,
    pub ebpf_active: bool,
    pub ebpf_note: String,
    pub duration_secs: f64,
    pub timestamp_utc: String,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct CpuMetrics {
    pub user_pct: f64,
    pub system_pct: f64,
    pub iowait_pct: f64,
    pub steal_pct: f64,
    pub irq_pct: f64,
    pub idle_pct: f64,
    pub load_1m: f64,
    pub load_5m: f64,
    pub load_15m: f64,
    pub runnable_tasks: u64,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct PsiResource {
    pub some_avg10: f64,
    pub some_avg60: f64,
    pub full_avg10: f64,
    pub full_avg60: f64,
    /// Exact percentage of wall-clock window spent in `some` stall.
    pub window_some_pct: f64,
    /// Exact percentage of wall-clock window spent in `full` stall.
    pub window_full_pct: f64,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct PsiMetrics {
    pub available: bool,
    pub cpu: PsiResource,
    pub memory: PsiResource,
    pub io: PsiResource,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct MemoryMetrics {
    pub total_mb: u64,
    pub available_mb: u64,
    pub used_pct: f64,
    pub swap_total_mb: u64,
    pub swap_used_mb: u64,
    pub swap_in_pages: u64,
    pub swap_out_pages: u64,
    pub direct_reclaim_scans: u64,
    pub oom_kills_window: u64,
    pub recent_oom_lines: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct CgroupThrottle {
    pub name: String,
    pub cgroup_path: String,
    pub is_container: bool,
    pub delta_periods: u64,
    pub delta_throttled: u64,
    pub delta_throttled_ms: f64,
    pub throttled_pct: f64,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct DiskDeviceStats {
    pub name: String,
    pub reads: u64,
    pub writes: u64,
    pub avg_await_ms: f64,
    pub busy_pct: f64,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct MountUsage {
    pub mountpoint: String,
    pub fs_type: String,
    pub used_pct: f64,
    pub inode_used_pct: f64,
    pub avail_gb: f64,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct DiskMetrics {
    pub devices: Vec<DiskDeviceStats>,
    pub mounts: Vec<MountUsage>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct NetworkMetrics {
    pub tcp_out_segs: u64,
    pub tcp_retrans_segs: u64,
    pub tcp_retrans_pct: f64,
    pub listen_overflows: u64,
    pub listen_drops: u64,
    pub conntrack_count: Option<u64>,
    pub conntrack_max: Option<u64>,
    pub conntrack_pct: Option<f64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct LatencyHistogram {
    pub buckets: Vec<u64>,
    pub count: u64,
    pub p50_us: u64,
    pub p95_us: u64,
    pub p99_us: u64,
}

impl Default for LatencyHistogram {
    fn default() -> Self {
        Self::from_buckets(vec![0u64; HIST_BUCKETS])
    }
}

impl LatencyHistogram {
    pub fn from_buckets(buckets: Vec<u64>) -> Self {
        let count: u64 = buckets.iter().sum();
        let p50_us = percentile_us(&buckets, count, 0.50);
        let p95_us = percentile_us(&buckets, count, 0.95);
        let p99_us = percentile_us(&buckets, count, 0.99);
        Self {
            buckets,
            count,
            p50_us,
            p95_us,
            p99_us,
        }
    }
}

fn bucket_upper_us(idx: usize) -> u64 {
    if idx == 0 {
        1
    } else {
        1u64.checked_shl(idx as u32).unwrap_or(u64::MAX)
    }
}

fn percentile_us(buckets: &[u64], total: u64, q: f64) -> u64 {
    if total == 0 {
        return 0;
    }
    let target = ((total as f64) * q).ceil() as u64;
    let mut acc = 0u64;
    for (i, &c) in buckets.iter().enumerate() {
        acc += c;
        if acc >= target {
            return bucket_upper_us(i);
        }
    }
    bucket_upper_us(buckets.len().saturating_sub(1))
}

#[derive(Debug, Clone, Serialize)]
pub struct ProcLatency {
    pub pid: u32,
    pub comm: String,
    pub container: Option<String>,
    pub count: u64,
    pub avg_us: u64,
    pub max_us: u64,
    pub total_ms: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct RetransOffender {
    pub pid: u32,
    pub comm: String,
    pub dport: u16,
    pub count: u64,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct EbpfMetrics {
    pub active: bool,
    pub attached_probes: Vec<String>,
    pub warnings: Vec<String>,
    pub runq_hist: LatencyHistogram,
    pub runq_top: Vec<ProcLatency>,
    pub bio_hist: LatencyHistogram,
    pub bio_top: Vec<ProcLatency>,
    pub tcp_retrans_total: u64,
    pub tcp_retrans_top: Vec<RetransOffender>,
    pub dns_hist: LatencyHistogram,
    pub dns_top: Vec<ProcLatency>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct TelemetrySnapshot {
    pub host: HostInfo,
    pub cpu: CpuMetrics,
    pub psi: PsiMetrics,
    pub memory: MemoryMetrics,
    pub cgroup_throttles: Vec<CgroupThrottle>,
    pub disk: DiskMetrics,
    pub network: NetworkMetrics,
    pub ebpf: EbpfMetrics,
}

#[derive(Debug, Clone, Serialize)]
pub struct DiagnosisReport {
    pub snapshot: TelemetrySnapshot,
    pub findings: Vec<Finding>,
}

pub fn format_us(us: u64) -> String {
    if us >= 1_000_000 {
        format!("{:.2}s", us as f64 / 1_000_000.0)
    } else if us >= 1_000 {
        format!("{:.1}ms", us as f64 / 1_000.0)
    } else {
        format!("{us}µs")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn histogram_percentiles_work() {
        let mut buckets = vec![0u64; HIST_BUCKETS];
        buckets[10] = 90; // ~1ms
        buckets[14] = 9; // ~16ms
        buckets[17] = 1; // ~131ms
        let h = LatencyHistogram::from_buckets(buckets);
        assert_eq!(h.count, 100);
        assert_eq!(h.p50_us, 1024);
        assert_eq!(h.p95_us, 16384);
        assert_eq!(h.p99_us, 16384);
    }
}
