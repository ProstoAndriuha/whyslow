use owo_colors::OwoColorize;
use whyslow_common::HIST_BUCKETS;

use crate::model::{format_us, DiagnosisReport, LatencyHistogram, Severity};

pub fn render_terminal(report: &DiagnosisReport, no_color: bool, hist: bool) -> String {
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
        if hist {
            append_histogram(&mut out, "runq", &ebpf.runq_hist, no_color);
            append_histogram(&mut out, "bio", &ebpf.bio_hist, no_color);
            append_histogram(&mut out, "dns", &ebpf.dns_hist, no_color);
        }
    }
    out.push('\n');
    out
}

fn bucket_range(index: usize) -> String {
    if index == 0 {
        return "<1µs".to_string();
    }
    let lower = format_us(1 << (index - 1));
    if index == HIST_BUCKETS - 1 {
        format!(">={lower}")
    } else {
        format!("{lower}..{}", format_us(1 << index))
    }
}

fn append_histogram(out: &mut String, name: &str, hist: &LatencyHistogram, no_color: bool) {
    const BAR_WIDTH: u128 = 24;
    let buckets = hist.buckets.iter().take(HIST_BUCKETS);
    let peak = buckets.clone().copied().max().unwrap_or(0);
    if peak == 0 {
        return;
    }
    out.push_str(&format!("  {name} latency:\n"));
    for (index, &count) in buckets.enumerate() {
        if count == 0 {
            continue;
        }
        // Round up so even the smallest non-empty bucket remains visible.
        let width = (u128::from(count) * BAR_WIDTH).div_ceil(u128::from(peak)) as usize;
        let bar = paint(&"#".repeat(width), Color::Cyan, no_color);
        let range = bucket_range(index);
        out.push_str(&format!("    {range:>16} {count:>8} |{bar}\n"));
    }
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::TelemetrySnapshot;

    fn empty_report() -> DiagnosisReport {
        let mut snapshot = TelemetrySnapshot::default();
        snapshot.ebpf.active = true;
        DiagnosisReport {
            snapshot,
            findings: vec![],
        }
    }

    #[test]
    fn histogram_ranges_include_open_ends() {
        assert_eq!(bucket_range(0), "<1µs");
        assert_eq!(bucket_range(1), "1µs..2µs");
        assert_eq!(bucket_range(10), "512µs..1.0ms");
        assert_eq!(bucket_range(11), "1.0ms..2.0ms");
        assert_eq!(bucket_range(HIST_BUCKETS - 1), ">=4.19s");
    }

    #[test]
    fn empty_histograms_leave_the_summary_unchanged() {
        let mut report = empty_report();
        report.snapshot.ebpf.runq_hist = LatencyHistogram::from_buckets(vec![]);
        let summary = render_terminal(&report, true, false);
        assert_eq!(render_terminal(&report, true, true), summary);
    }

    #[test]
    fn histograms_show_only_populated_buckets_with_proportional_bars() {
        let mut report = empty_report();
        let mut buckets = vec![0; HIST_BUCKETS];
        buckets[11] = 2;
        buckets[12] = 4;
        report.snapshot.ebpf.runq_hist = LatencyHistogram::from_buckets(buckets);

        assert!(!render_terminal(&report, true, false).contains("runq latency:"));
        let plain = render_terminal(&report, true, true);
        assert!(!plain.contains('\x1b'));
        let (_, rows) = plain.split_once("runq latency:\n").unwrap();
        assert_eq!(
            rows.split_whitespace().collect::<Vec<_>>(),
            [
                "1.0ms..2.0ms",
                "2",
                "|############",
                "2.0ms..4.1ms",
                "4",
                "|########################",
            ]
        );

        report.snapshot.ebpf.bio_hist = LatencyHistogram::from_buckets(vec![1]);
        report.snapshot.ebpf.dns_hist = LatencyHistogram::from_buckets(vec![0, 1]);
        let colored = render_terminal(&report, false, true);
        assert!(colored.contains("bio latency:"));
        assert!(colored.contains("dns latency:"));
        assert!(colored.contains("|\x1b["));
    }
}
