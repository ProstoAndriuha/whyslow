use crate::model::{format_us, DiagnosisReport, Severity};

pub fn render_html(report: &DiagnosisReport) -> String {
    let h = &report.snapshot.host;
    let c = &report.snapshot.cpu;
    let m = &report.snapshot.memory;
    let p = &report.snapshot.psi;
    let ebpf = &report.snapshot.ebpf;

    let mut cards = String::new();
    for f in &report.findings {
        let cls = match f.severity {
            Severity::Critical => "critical",
            Severity::Warn => "warn",
            Severity::Info => "info",
            Severity::Ok => "ok",
        };
        let mut details = String::new();
        for ev in &f.evidence {
            details.push_str(&format!(
                "<div class=\"meta\"><span>Evidence:</span> {}</div>",
                escape_html(ev)
            ));
        }
        for culp in &f.culprits {
            details.push_str(&format!(
                "<div class=\"meta\"><span>Culprit:</span> <code>{}</code></div>",
                escape_html(culp)
            ));
        }
        if !f.action.is_empty() {
            details.push_str(&format!(
                "<div class=\"action\"><strong>Action:</strong> {}</div>",
                escape_html(&f.action)
            ));
        }
        cards.push_str(&format!(
            "<div class=\"card {cls}\"><div class=\"card-head\"><span class=\"badge {cls}\">{}</span><span class=\"title\">{}</span><span class=\"cat\">{}</span></div>{details}</div>",
            f.severity.label(),
            escape_html(&f.title),
            escape_html(&f.category)
        ));
    }

    format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>whyslow — {host}</title>
<style>
  :root {{
    --bg: #0d1117; --panel: #161b22; --border: #30363d; --text: #e6edf3; --muted: #8b949e;
    --red: #f85149; --yellow: #d29922; --green: #3fb950; --cyan: #58a6ff;
  }}
  * {{ box-sizing: border-box; }}
  body {{ margin: 0; padding: 32px 20px; background: var(--bg); color: var(--text); font-family: ui-sans-serif, system-ui, -apple-system, sans-serif; line-height: 1.5; }}
  .wrap {{ max-width: 960px; margin: 0 auto; }}
  header {{ display: flex; flex-wrap: wrap; justify-content: space-between; align-items: baseline; border-bottom: 1px solid var(--border); padding-bottom: 16px; margin-bottom: 24px; }}
  h1 {{ margin: 0; font-size: 1.6rem; }}
  .sub {{ color: var(--muted); font-size: 0.9rem; }}
  .grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 12px; margin-bottom: 24px; }}
  .kpi {{ background: var(--panel); border: 1px solid var(--border); border-radius: 10px; padding: 14px 16px; }}
  .kpi .k {{ color: var(--muted); font-size: 0.8rem; text-transform: uppercase; letter-spacing: .04em; }}
  .kpi .v {{ font-size: 1.35rem; font-weight: 700; margin-top: 4px; }}
  .kpi .s {{ color: var(--muted); font-size: 0.82rem; margin-top: 2px; }}
  .card {{ background: var(--panel); border: 1px solid var(--border); border-left: 4px solid var(--border); border-radius: 10px; padding: 16px 18px; margin-bottom: 12px; }}
  .card.critical {{ border-left-color: var(--red); }}
  .card.warn {{ border-left-color: var(--yellow); }}
  .card.ok {{ border-left-color: var(--green); }}
  .card-head {{ display: flex; flex-wrap: wrap; align-items: center; gap: 10px; }}
  .badge {{ font-size: 0.75rem; font-weight: 700; padding: 2px 8px; border-radius: 999px; }}
  .badge.critical {{ background: rgba(248,81,73,.18); color: var(--red); }}
  .badge.warn {{ background: rgba(210,153,34,.18); color: var(--yellow); }}
  .badge.ok {{ background: rgba(63,185,80,.18); color: var(--green); }}
  .badge.info {{ background: rgba(88,166,255,.18); color: var(--cyan); }}
  .title {{ font-weight: 600; font-size: 1.02rem; }}
  .cat {{ margin-left: auto; color: var(--muted); font-size: 0.82rem; }}
  .meta {{ margin-top: 8px; font-size: 0.9rem; color: var(--text); }}
  .meta span {{ color: var(--muted); margin-right: 6px; }}
  code {{ background: #0b0f14; padding: 2px 6px; border-radius: 5px; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 0.85em; }}
  .action {{ margin-top: 10px; padding-top: 8px; border-top: 1px dashed var(--border); color: var(--cyan); font-size: 0.9rem; }}
  footer {{ margin-top: 28px; color: var(--muted); font-size: 0.82rem; text-align: center; }}
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div>
      <h1>whyslow &mdash; {host}</h1>
      <div class="sub">Linux {kernel} &middot; {cores} vCPU &middot; {mem_total} MB RAM &middot; Window {dur:.1}s &middot; {ebpf_note}</div>
    </div>
    <div class="sub">{ts}</div>
  </header>

  <section class="grid">
    <div class="kpi">
      <div class="k">CPU Busy / Steal</div>
      <div class="v">{cpu_busy:.1}% / {steal:.1}%</div>
      <div class="s">iowait {iowait:.1}% &middot; load {l1:.2}</div>
    </div>
    <div class="kpi">
      <div class="k">Memory Used</div>
      <div class="v">{mem_pct:.1}%</div>
      <div class="s">{mem_avail} MB avail &middot; swap {swap_used} MB</div>
    </div>
    <div class="kpi">
      <div class="k">PSI Stall (Window)</div>
      <div class="v">IO {io_psi:.1}%</div>
      <div class="s">CPU {cpu_psi:.1}% &middot; Mem {mem_psi:.1}%</div>
    </div>
    <div class="kpi">
      <div class="k">eBPF Tail Latency</div>
      <div class="v">BIO {bio_p99}</div>
      <div class="s">RunQ {runq_p99} &middot; DNS {dns_p95}</div>
    </div>
  </section>

  <section>
    {cards}
  </section>

  <footer>Generated by <strong>whyslow</strong> &mdash; single-binary eBPF &amp; Linux performance doctor</footer>
</div>
</body>
</html>
"#,
        host = escape_html(&h.hostname),
        kernel = escape_html(&h.kernel_release),
        cores = h.cpu_cores,
        mem_total = h.mem_total_mb,
        dur = h.duration_secs,
        ebpf_note = escape_html(&h.ebpf_note),
        ts = escape_html(&h.timestamp_utc),
        cpu_busy = c.user_pct + c.system_pct + c.irq_pct,
        steal = c.steal_pct,
        iowait = c.iowait_pct,
        l1 = c.load_1m,
        mem_pct = m.used_pct,
        mem_avail = m.available_mb,
        swap_used = m.swap_used_mb,
        io_psi = p.io.window_some_pct,
        cpu_psi = p.cpu.window_some_pct,
        mem_psi = p.memory.window_some_pct,
        bio_p99 = if ebpf.active {
            format_us(ebpf.bio_hist.p99_us)
        } else {
            "n/a".to_string()
        },
        runq_p99 = if ebpf.active {
            format_us(ebpf.runq_hist.p99_us)
        } else {
            "n/a".to_string()
        },
        dns_p95 = if ebpf.active {
            format_us(ebpf.dns_hist.p95_us)
        } else {
            "n/a".to_string()
        },
        cards = cards,
    )
}

fn escape_html(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}
