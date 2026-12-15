use crate::model::{Finding, Severity, TelemetrySnapshot};
use crate::rules::DiagnosticRule;

pub struct MemoryRule;

impl DiagnosticRule for MemoryRule {
    fn id(&self) -> &'static str {
        "memory"
    }

    fn evaluate(&self, snap: &TelemetrySnapshot) -> Vec<Finding> {
        let mem = &snap.memory;
        let mem_psi_some = snap
            .psi
            .memory
            .window_some_pct
            .max(snap.psi.memory.some_avg10);
        let mem_psi_full = snap
            .psi
            .memory
            .window_full_pct
            .max(snap.psi.memory.full_avg10);
        let swap_pages = mem.swap_in_pages + mem.swap_out_pages;

        let severity = if mem.oom_kills_window > 0
            || mem_psi_full >= 5.0
            || mem.used_pct >= 96.0
            || (mem.direct_reclaim_scans > 1000 && mem.used_pct >= 88.0)
        {
            Severity::Critical
        } else if mem_psi_some >= 5.0
            || swap_pages >= 256
            || mem.used_pct >= 88.0
            || !mem.recent_oom_lines.is_empty()
        {
            Severity::Warn
        } else {
            Severity::Ok
        };

        if severity == Severity::Ok {
            return vec![Finding {
                severity: Severity::Ok,
                category: "Memory".to_string(),
                title: format!(
                    "Memory: {} MB available / {} MB total ({:.1}% used), 0 OOM kills",
                    mem.available_mb, mem.total_mb, mem.used_pct
                ),
                evidence: vec![],
                culprits: vec![],
                action: String::new(),
            }];
        }

        let mut evidence = vec![format!(
            "RAM: {} MB available / {} MB total ({:.1}% used) | Swap used: {} / {} MB",
            mem.available_mb, mem.total_mb, mem.used_pct, mem.swap_used_mb, mem.swap_total_mb
        )];
        if snap.psi.available {
            evidence.push(format!(
                "Memory PSI: some={:.1}% full={:.1}%",
                mem_psi_some, mem_psi_full
            ));
        }
        if swap_pages > 0 || mem.direct_reclaim_scans > 0 {
            evidence.push(format!(
                "Reclaim activity: swap_in={} pages, swap_out={} pages, direct_reclaim_scans={}",
                mem.swap_in_pages, mem.swap_out_pages, mem.direct_reclaim_scans
            ));
        }
        if mem.oom_kills_window > 0 {
            evidence.push(format!(
                "OOM killer triggered {} time(s) during this window!",
                mem.oom_kills_window
            ));
        }

        let culprits = mem.recent_oom_lines.clone();

        vec![Finding {
            severity,
            category: "Memory".to_string(),
            title: if mem.oom_kills_window > 0 || !mem.recent_oom_lines.is_empty() {
                "Memory exhaustion / OOM killer activity".to_string()
            } else if swap_pages >= 256 {
                "Active swap thrashing / memory pressure".to_string()
            } else {
                "High memory pressure / direct reclaim stalls".to_string()
            },
            evidence,
            culprits,
            action: "Check top RSS processes (`ps aux --sort=-%mem | head`), cap JVM/Node/DB memory buffers, or add RAM/zram.".to_string(),
        }]
    }
}
