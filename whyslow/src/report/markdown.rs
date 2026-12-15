use crate::model::{format_us, DiagnosisReport, Severity};

pub fn render_markdown(report: &DiagnosisReport) -> String {
    let h = &report.snapshot.host;
    let c = &report.snapshot.cpu;
    let m = &report.snapshot.memory;
    let ebpf = &report.snapshot.ebpf;

    let mut out = String::new();
    out.push_str(&format!("# whyslow Report — `{}`\n\n", h.hostname));
    out.push_str(&format!(
        "- **Timestamp:** `{}`\n- **Kernel:** `{}` ({} vCPU, {} MB RAM)\n- **Window:** `{:.1}s` | **Probes:** `{}`\n\n",
        h.timestamp_utc, h.kernel_release, h.cpu_cores, h.mem_total_mb, h.duration_secs, h.ebpf_note
    ));

    out.push_str("## Diagnosis\n\n");
    for f in &report.findings {
        let icon = match f.severity {
            Severity::Critical => "🔴 **CRITICAL**",
            Severity::Warn => "🟡 **WARN**",
            Severity::Info => "🔵 **INFO**",
            Severity::Ok => "🟢 **OK**",
        };
        out.push_str(&format!("### {icon} — {} ({})\n", f.title, f.category));
        for ev in &f.evidence {
            out.push_str(&format!("- **Evidence:** {ev}\n"));
        }
        for culp in &f.culprits {
            out.push_str(&format!("- **Culprit:** `{culp}`\n"));
        }
        if !f.action.is_empty() {
            out.push_str(&format!("- **Action:** {}\n", f.action));
        }
        out.push('\n');
    }

    out.push_str("## Telemetry Snapshot\n\n");
    out.push_str("| Metric | Value |\n| :--- | :--- |\n");
    out.push_str(&format!(
        "| CPU | user `{:.1}%`, sys `{:.1}%`, iowait `{:.1}%`, steal `{:.1}%`, idle `{:.1}%` |\n",
        c.user_pct, c.system_pct, c.iowait_pct, c.steal_pct, c.idle_pct
    ));
    out.push_str(&format!(
        "| Load Avg | `{:.2}` / `{:.2}` / `{:.2}` ({} vCPU) |\n",
        c.load_1m, c.load_5m, c.load_15m, h.cpu_cores
    ));
    out.push_str(&format!(
        "| Memory | `{} MB` avail / `{} MB` total (`{:.1}%` used) |\n",
        m.available_mb, m.total_mb, m.used_pct
    ));
    if ebpf.active {
        out.push_str(&format!(
            "| eBPF Runqueue | p50 `{}`, p95 `{}`, p99 `{}` ({} wakeups) |\n",
            format_us(ebpf.runq_hist.p50_us),
            format_us(ebpf.runq_hist.p95_us),
            format_us(ebpf.runq_hist.p99_us),
            ebpf.runq_hist.count
        ));
        out.push_str(&format!(
            "| eBPF Block I/O | p50 `{}`, p95 `{}`, p99 `{}` ({} ops) |\n",
            format_us(ebpf.bio_hist.p50_us),
            format_us(ebpf.bio_hist.p95_us),
            format_us(ebpf.bio_hist.p99_us),
            ebpf.bio_hist.count
        ));
        out.push_str(&format!(
            "| eBPF Network | TCP retransmits `{}`, DNS p95 `{}` ({} queries) |\n",
            ebpf.tcp_retrans_total,
            format_us(ebpf.dns_hist.p95_us),
            ebpf.dns_hist.count
        ));
    }
    out
}
