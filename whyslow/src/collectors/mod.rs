pub mod cgroup;
pub mod cpu;
pub mod disk;
pub mod ebpf;
pub mod memory;
pub mod network;
pub mod psi;

use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::model::{HostInfo, TelemetrySnapshot};

pub fn collect_snapshot(duration: Duration, enable_ebpf: bool, top_n: usize) -> TelemetrySnapshot {
    let btf_available = std::path::Path::new("/sys/kernel/btf/vmlinux").exists();

    // 1. Start eBPF probes (with graceful fallback if no BTF / CAP_BPF / root)
    let mut ebpf_session = if enable_ebpf {
        ebpf::EbpfSession::start()
    } else {
        ebpf::EbpfSession::disabled("disabled via --no-ebpf")
    };

    // 2. Capture "before" snapshots
    let cpu_before = cpu::read_cpu_raw();
    let psi_before = psi::read_psi_raw();
    let mem_before = memory::read_vmstat_raw();
    let cg_before = cgroup::scan_cgroup_cpu_stats();
    let disk_before = disk::read_diskstats_raw();
    let net_before = network::read_net_raw();

    let t0 = Instant::now();
    thread::sleep(duration);
    let elapsed = t0.elapsed();
    let elapsed_secs = elapsed.as_secs_f64().max(0.001);

    // 3. Capture "after" snapshots
    let cpu_after = cpu::read_cpu_raw();
    let psi_after = psi::read_psi_raw();
    let mem_after = memory::read_vmstat_raw();
    let cg_after = cgroup::scan_cgroup_cpu_stats();
    let disk_after = disk::read_diskstats_raw();
    let net_after = network::read_net_raw();

    // 4. Resolve Docker container names once (best-effort)
    let docker_names = cgroup::resolve_docker_container_names();

    // 5. Finalize eBPF metrics
    let (ebpf_metrics, ebpf_note) = ebpf_session.finish(top_n, &docker_names);

    let mem_metrics = memory::compute_memory(&mem_before, &mem_after);
    let host = HostInfo {
        hostname: cpu::read_hostname(),
        kernel_release: cpu::read_kernel_release(),
        cpu_cores: cpu::cpu_count(),
        mem_total_mb: mem_metrics.total_mb,
        btf_available,
        ebpf_active: ebpf_metrics.active,
        ebpf_note,
        duration_secs: elapsed_secs,
        timestamp_utc: format_utc_now(),
    };

    TelemetrySnapshot {
        host,
        cpu: cpu::compute_cpu(&cpu_before, &cpu_after),
        psi: psi::compute_psi(&psi_before, &psi_after, elapsed_secs),
        memory: mem_metrics,
        cgroup_throttles: cgroup::compute_throttles(&cg_before, &cg_after, &docker_names, top_n),
        disk: disk::compute_disk(&disk_before, &disk_after, elapsed_secs),
        network: network::compute_network(&net_before, &net_after),
        ebpf: ebpf_metrics,
    }
}

fn format_utc_now() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    // Compact ISO-8601 UTC without pulling in chrono
    let days = secs / 86400;
    let rem = secs % 86400;
    let h = rem / 3600;
    let m = (rem % 3600) / 60;
    let s = rem % 60;
    let (year, month, day) = civil_from_days(days as i64);
    format!("{year:04}-{month:02}-{day:02}T{h:02}:{m:02}:{s:02}Z")
}

/// Howard Hinnant's civil-from-days algorithm (exact Gregorian date from Unix days).
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    (year, m as u32, d as u32)
}
