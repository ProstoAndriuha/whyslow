use crate::model::{format_us, Finding, Severity, TelemetrySnapshot};
use crate::rules::DiagnosticRule;

pub struct DiskIoRule;

impl DiagnosticRule for DiskIoRule {
    fn id(&self) -> &'static str {
        "disk_io"
    }

    fn evaluate(&self, snap: &TelemetrySnapshot) -> Vec<Finding> {
        let mut findings = Vec::new();

        // 1. Disk latency & I/O saturation
        let bio_p99 = snap.ebpf.bio_hist.p99_us;
        let bio_p95 = snap.ebpf.bio_hist.p95_us;
        let io_psi_some = snap.psi.io.window_some_pct.max(snap.psi.io.some_avg10);
        let io_psi_full = snap.psi.io.window_full_pct.max(snap.psi.io.full_avg10);
        let max_await = snap
            .disk
            .devices
            .iter()
            .map(|d| d.avg_await_ms)
            .fold(0.0_f64, f64::max);
        let max_busy = snap
            .disk
            .devices
            .iter()
            .map(|d| d.busy_pct)
            .fold(0.0_f64, f64::max);

        // Require enough block I/O samples before alerting on tail latency alone
        let bio_significant = snap.ebpf.bio_hist.count >= 25;
        let io_sev = if (bio_significant && bio_p99 >= 100_000)
            || io_psi_full >= 10.0
            || io_psi_some >= 25.0
            || snap.cpu.iowait_pct >= 25.0
            || (max_busy >= 90.0 && max_await >= 25.0)
        {
            Severity::Critical
        } else if (bio_significant && bio_p99 >= 25_000)
            || io_psi_some >= 8.0
            || snap.cpu.iowait_pct >= 10.0
            || (max_busy >= 75.0 && max_await >= 10.0)
        {
            Severity::Warn
        } else {
            Severity::Ok
        };

        if io_sev == Severity::Ok {
            let mut title = format!("Disk I/O: iowait {:.1}%", snap.cpu.iowait_pct);
            if snap.ebpf.active && snap.ebpf.bio_hist.count > 0 {
                title.push_str(&format!(
                    ", block I/O p99 = {} ({} ops)",
                    format_us(bio_p99),
                    snap.ebpf.bio_hist.count
                ));
            }
            findings.push(Finding {
                severity: Severity::Ok,
                category: "Disk I/O".to_string(),
                title,
                evidence: vec![],
                culprits: vec![],
                action: String::new(),
            });
        } else {
            let mut evidence = vec![format!("CPU iowait = {:.1}%", snap.cpu.iowait_pct)];
            if snap.ebpf.active && snap.ebpf.bio_hist.count > 0 {
                evidence.push(format!(
                    "eBPF block I/O latency: p50={} p95={} p99={} ({} ops)",
                    format_us(snap.ebpf.bio_hist.p50_us),
                    format_us(bio_p95),
                    format_us(bio_p99),
                    snap.ebpf.bio_hist.count
                ));
            }
            if snap.psi.available {
                evidence.push(format!(
                    "IO PSI: some={:.1}% full={:.1}%",
                    io_psi_some, io_psi_full
                ));
            }
            for dev in snap.disk.devices.iter().take(2) {
                evidence.push(format!(
                    "Device /dev/{}: busy={:.1}% avg_await={:.1}ms ({} r / {} w)",
                    dev.name, dev.busy_pct, dev.avg_await_ms, dev.reads, dev.writes
                ));
            }

            let culprits = snap
                .ebpf
                .bio_top
                .iter()
                .map(|p| {
                    let ctr = p
                        .container
                        .as_deref()
                        .map(|c| format!(", container: {c}"))
                        .unwrap_or_default();
                    format!(
                        "{} (PID {}{}) — {} ops, avg {}, max {}",
                        p.comm,
                        p.pid,
                        ctr,
                        p.count,
                        format_us(p.avg_us),
                        format_us(p.max_us)
                    )
                })
                .collect();

            findings.push(Finding {
                severity: io_sev,
                category: "Disk I/O".to_string(),
                title: "Disk I/O latency / storage saturation".to_string(),
                evidence,
                culprits,
                action: "Check heavy fsync/write workloads (DB checkpoints, verbose logging, backups) or VPS IOPS throttling.".to_string(),
            });
        }

        // 2. Disk space & inode exhaustion
        for m in &snap.disk.mounts {
            if m.used_pct >= 90.0 || m.inode_used_pct >= 90.0 {
                let sev = if m.used_pct >= 97.0 || m.inode_used_pct >= 97.0 {
                    Severity::Critical
                } else {
                    Severity::Warn
                };
                findings.push(Finding {
                    severity: sev,
                    category: "Storage".to_string(),
                    title: format!("Filesystem '{}' nearly full", m.mountpoint),
                    evidence: vec![format!(
                        "Space used: {:.1}% ({:.2} GB free) | Inodes used: {:.1}% ({})",
                        m.used_pct, m.avail_gb, m.inode_used_pct, m.fs_type
                    )],
                    culprits: vec![],
                    action: format!(
                        "Free disk space or clean old logs/Docker images on '{}' (check `du -xhd1 {}` and `docker system df`).",
                        m.mountpoint, m.mountpoint
                    ),
                });
            }
        }

        findings
    }
}
