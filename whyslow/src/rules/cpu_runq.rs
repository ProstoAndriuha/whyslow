use crate::model::{format_us, Finding, Severity, TelemetrySnapshot};
use crate::rules::DiagnosticRule;

pub struct CpuRunqRule;

impl DiagnosticRule for CpuRunqRule {
    fn id(&self) -> &'static str {
        "cpu_runq"
    }

    fn evaluate(&self, snap: &TelemetrySnapshot) -> Vec<Finding> {
        let cores = snap.host.cpu_cores.max(1) as f64;
        let load_ratio = snap.cpu.load_1m / cores;
        let psi_cpu = snap.psi.cpu.window_some_pct.max(snap.psi.cpu.some_avg10);
        let runq_p99 = snap.ebpf.runq_hist.p99_us;
        let runq_p95 = snap.ebpf.runq_hist.p95_us;
        let active_cpu = snap.cpu.user_pct + snap.cpu.system_pct + snap.cpu.irq_pct;

        let severity = if runq_p99 >= 50_000
            || psi_cpu >= 25.0
            || (active_cpu >= 92.0 && load_ratio >= 2.0)
        {
            Severity::Critical
        } else if runq_p99 >= 10_000 || psi_cpu >= 8.0 || (active_cpu >= 80.0 && load_ratio >= 1.5)
        {
            Severity::Warn
        } else {
            Severity::Ok
        };

        if severity == Severity::Ok {
            let mut title = format!(
                "CPU: {:.1}% busy (load {:.2} on {} cores)",
                active_cpu, snap.cpu.load_1m, snap.host.cpu_cores
            );
            if snap.ebpf.active && snap.ebpf.runq_hist.count > 0 {
                title.push_str(&format!(", runq p99 = {}", format_us(runq_p99)));
            }
            return vec![Finding {
                severity: Severity::Ok,
                category: "CPU".to_string(),
                title,
                evidence: vec![],
                culprits: vec![],
                action: String::new(),
            }];
        }

        let mut evidence = vec![format!(
            "CPU usage: user={:.1}% sys={:.1}% idle={:.1}% | load1={:.2} ({} vCPU)",
            snap.cpu.user_pct,
            snap.cpu.system_pct,
            snap.cpu.idle_pct,
            snap.cpu.load_1m,
            snap.host.cpu_cores
        )];
        if snap.ebpf.active && snap.ebpf.runq_hist.count > 0 {
            evidence.push(format!(
                "eBPF runqueue latency: p50={} p95={} p99={} ({} wakeups)",
                format_us(snap.ebpf.runq_hist.p50_us),
                format_us(runq_p95),
                format_us(runq_p99),
                snap.ebpf.runq_hist.count
            ));
        }
        if snap.psi.available {
            evidence.push(format!(
                "CPU PSI: some={:.1}% (window) / avg10={:.1}%",
                snap.psi.cpu.window_some_pct, snap.psi.cpu.some_avg10
            ));
        }

        let culprits = snap
            .ebpf
            .runq_top
            .iter()
            .map(|p| {
                let ctr = p
                    .container
                    .as_deref()
                    .map(|c| format!(", container: {c}"))
                    .unwrap_or_default();
                format!(
                    "{} (PID {}{}) — {} delays >=1ms, max {}",
                    p.comm,
                    p.pid,
                    ctr,
                    p.count,
                    format_us(p.max_us)
                )
            })
            .collect();

        vec![Finding {
            severity,
            category: "CPU".to_string(),
            title: "CPU saturation / scheduler runqueue delays".to_string(),
            evidence,
            culprits,
            action: "Reduce thread/worker concurrency to match vCPU count, profile hot processes, or scale up CPU cores.".to_string(),
        }]
    }
}
