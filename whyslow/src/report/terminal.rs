use owo_colors::OwoColorize;

use crate::model::{format_us, DiagnosisReport, Severity};

pub fn render_terminal(report: &DiagnosisReport, no_color: bool) -> String {
    let mut out = String::new();
    let h = &report.snapshot.host;
    let c = &report.snapshot.cpu;
    let m = &report.snapshot.memory;
    let ebpf = &report.snapshot.ebpf;

    let badge = if h.ebpf_active {
        paint("[eBPF]", Color::Green, no_color)
    } else {
        paint("[FALLBACK]", Color::Yellow, no_color)
    };

    out.push_str(&format!(
        "\n{} {} | Linux {} | {} vCPU | {} MB RAM | Window: {:.1}s\n",
        badge,
        paint(&h.hostname, Color::Bold, no_color),
        h.kernel_release,
        h.cpu_cores,
        h.mem_total_mb,
        h.duration_secs
    ));
    out.push_str(&format!(
        "  Probe status: {}\n",
        paint(&h.ebpf_note, Color::Dim, no_color)
    ));

    let issues: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.severity >= Severity::Warn)
        .collect();
    let oks: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.severity < Severity::Warn)
        .collect();

    let header = if issues.is_empty() {
        "DIAGNOSIS (all checks healthy)".to_string()
    } else {
        format!(
            "DIAGNOSIS ({} issue{} found)",
            issues.len(),
            if issues.len() == 1 { "" } else { "s" }
        )
    };
    out.push_str(&format!(
        "\n{}\n",
        paint(
            &format!("═══ {header} ══════════════════════════════════════════════"),
            Color::Bold,
            no_color
        )
    ));

    for f in &issues {
        let tag = match f.severity {
            Severity::Critical => paint("[CRITICAL]", Color::Red, no_color),
            Severity::Warn => paint("[WARN]", Color::Yellow, no_color),
            Severity::Info => paint("[INFO]", Color::Cyan, no_color),
            Severity::Ok => paint("[OK]", Color::Green, no_color),
        };
        out.push_str(&format!(
            "\n{} {} ({})\n",
            tag,
            paint(&f.title, Color::Bold, no_color),
            f.category
        ));
        for ev in &f.evidence {
            out.push_str(&format!("  Evidence:  {ev}\n"));
        }
        for (idx, culp) in f.culprits.iter().enumerate() {
            let label = if idx == 0 { "Culprit:  " } else { "          " };
            out.push_str(&format!("  {label} {culp}\n"));
        }
        if !f.action.is_empty() {
            out.push_str(&format!(
                "  Action:    {}\n",
                paint(&f.action, Color::Cyan, no_color)
            ));
        }
    }

    if !oks.is_empty() {
        out.push('\n');
        for f in &oks {
            let tag = paint("[OK]", Color::Green, no_color);
            out.push_str(&format!("{tag} {}\n", f.title));
        }
    }

    // Compact telemetry footer
    out.push_str(&format!(
        "\n{}\n",
        paint(
            "─── SNAPSHOT SUMMARY ───────────────────────────────────────────────",
            Color::Dim,
            no_color
        )
    ));
    out.push_str(&format!(
        "  CPU:    user={:.1}% sys={:.1}% iowait={:.1}% steal={:.1}% idle={:.1}% | load={:.2}/{:.2}/{:.2}\n",
        c.user_pct, c.system_pct, c.iowait_pct, c.steal_pct, c.idle_pct, c.load_1m, c.load_5m, c.load_15m
    ));
    out.push_str(&format!(
        "  Memory: {}/{} MB avail ({:.1}% used) | swap={}/{} MB | direct_reclaim={}\n",
        m.available_mb,
        m.total_mb,
        m.used_pct,
        m.swap_used_mb,
        m.swap_total_mb,
        m.direct_reclaim_scans
    ));
    if report.snapshot.psi.available {
        let p = &report.snapshot.psi;
        out.push_str(&format!(
            "  PSI:    cpu={:.1}% | mem some={:.1}% full={:.1}% | io some={:.1}% full={:.1}%\n",
            p.cpu.window_some_pct,
            p.memory.window_some_pct,
            p.memory.window_full_pct,
            p.io.window_some_pct,
            p.io.window_full_pct
        ));
    }
    if ebpf.active {
        out.push_str(&format!(
            "  eBPF:   runq p99={} ({} ops) | bio p99={} ({} ops) | tcp_retrans={} | dns p95={} ({} q)\n",
            format_us(ebpf.runq_hist.p99_us),
            ebpf.runq_hist.count,
            format_us(ebpf.bio_hist.p99_us),
            ebpf.bio_hist.count,
            ebpf.tcp_retrans_total,
            format_us(ebpf.dns_hist.p95_us),
            ebpf.dns_hist.count
        ));
    }
    out.push('\n');
    out
}

#[derive(Clone, Copy)]
enum Color {
    Red,
    Yellow,
    Green,
    Cyan,
    Bold,
    Dim,
}

fn paint(text: &str, color: Color, no_color: bool) -> String {
    if no_color {
        return text.to_string();
    }
    match color {
        Color::Red => format!("{}", text.red().bold()),
        Color::Yellow => format!("{}", text.yellow().bold()),
        Color::Green => format!("{}", text.green().bold()),
        Color::Cyan => format!("{}", text.cyan()),
        Color::Bold => format!("{}", text.bold()),
        Color::Dim => format!("{}", text.dimmed()),
    }
}
