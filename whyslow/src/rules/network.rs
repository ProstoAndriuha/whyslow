use crate::model::{format_us, Finding, Severity, TelemetrySnapshot};
use crate::rules::DiagnosticRule;

pub struct NetworkRule;

impl DiagnosticRule for NetworkRule {
    fn id(&self) -> &'static str {
        "network"
    }

    fn evaluate(&self, snap: &TelemetrySnapshot) -> Vec<Finding> {
        let mut findings = Vec::new();
        let net = &snap.network;

        // 1. TCP retransmits & listen drops
        let retrans_total = net.tcp_retrans_segs.max(snap.ebpf.tcp_retrans_total);
        let tcp_sev = if net.tcp_retrans_pct >= 3.0
            || retrans_total >= 100
            || net.listen_overflows >= 10
            || net.listen_drops >= 10
        {
            Severity::Critical
        } else if net.tcp_retrans_pct >= 0.8 || retrans_total >= 15 || net.listen_overflows > 0 {
            Severity::Warn
        } else {
            Severity::Ok
        };

        if tcp_sev != Severity::Ok {
            let mut evidence = vec![format!(
                "TCP retransmits: {} ({:.2}% of {} outgoing segments)",
                retrans_total, net.tcp_retrans_pct, net.tcp_out_segs
            )];
            if net.listen_overflows > 0 || net.listen_drops > 0 {
                evidence.push(format!(
                    "TCP listen queue drops: overflows={}, drops={}",
                    net.listen_overflows, net.listen_drops
                ));
            }
            let culprits = snap
                .ebpf
                .tcp_retrans_top
                .iter()
                .map(|r| {
                    format!(
                        "{} (PID {}) -> dport {} ({} retransmits)",
                        r.comm, r.pid, r.dport, r.count
                    )
                })
                .collect();

            findings.push(Finding {
                severity: tcp_sev,
                category: "Network".to_string(),
                title: "TCP retransmissions / packet loss or listen drops".to_string(),
                evidence,
                culprits,
                action: "Investigate packet loss to remote endpoints (`mtr`), NIC ring buffers, or increase `net.core.somaxconn` if listen drops are non-zero.".to_string(),
            });
        }

        // 2. DNS latency (from eBPF)
        let dns_p95 = snap.ebpf.dns_hist.p95_us;
        let dns_p99 = snap.ebpf.dns_hist.p99_us;
        if snap.ebpf.active && snap.ebpf.dns_hist.count > 0 && dns_p95 >= 80_000 {
            let sev = if dns_p95 >= 250_000 || dns_p99 >= 1_000_000 {
                Severity::Critical
            } else {
                Severity::Warn
            };
            let culprits = snap
                .ebpf
                .dns_top
                .iter()
                .map(|p| {
                    format!(
                        "{} (PID {}) — {} queries, avg {}, max {}",
                        p.comm,
                        p.pid,
                        p.count,
                        format_us(p.avg_us),
                        format_us(p.max_us)
                    )
                })
                .collect();

            findings.push(Finding {
                severity: sev,
                category: "DNS".to_string(),
                title: "Slow DNS resolution hurting tail latency".to_string(),
                evidence: vec![format!(
                    "eBPF DNS latency: p50={} p95={} p99={} ({} queries)",
                    format_us(snap.ebpf.dns_hist.p50_us),
                    format_us(dns_p95),
                    format_us(dns_p99),
                    snap.ebpf.dns_hist.count
                )],
                culprits,
                action: "Check `/etc/resolv.conf` upstream nameservers, enable local DNS caching (`systemd-resolved`/`dnsmasq`), or check `ndots` / IPv6 AAAA timeouts.".to_string(),
            });
        }

        // 3. Conntrack table exhaustion
        if let (Some(cnt), Some(max), Some(pct)) =
            (net.conntrack_count, net.conntrack_max, net.conntrack_pct)
        {
            if pct >= 80.0 {
                let sev = if pct >= 95.0 {
                    Severity::Critical
                } else {
                    Severity::Warn
                };
                findings.push(Finding {
                    severity: sev,
                    category: "Network".to_string(),
                    title: "Netfilter conntrack table nearing exhaustion".to_string(),
                    evidence: vec![format!("nf_conntrack: {cnt} / {max} ({pct:.1}% full)")],
                    culprits: vec![],
                    action: "Increase `net.netfilter.nf_conntrack_max` via sysctl to prevent silent packet drops.".to_string(),
                });
            }
        }

        if findings.is_empty() {
            let mut title = format!("Network: {} TCP retransmits", retrans_total);
            if snap.ebpf.active && snap.ebpf.dns_hist.count > 0 {
                title.push_str(&format!(", DNS p95 = {}", format_us(dns_p95)));
            }
            if let Some(pct) = net.conntrack_pct {
                title.push_str(&format!(", conntrack {:.1}%", pct));
            }
            findings.push(Finding {
                severity: Severity::Ok,
                category: "Network".to_string(),
                title,
                evidence: vec![],
                culprits: vec![],
                action: String::new(),
            });
        }

        findings
    }
}
