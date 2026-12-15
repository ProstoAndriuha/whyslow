use std::collections::HashMap;
use std::fs;

use crate::model::NetworkMetrics;

#[derive(Debug, Default, Clone)]
pub struct NetRaw {
    pub tcp_out_segs: u64,
    pub tcp_retrans_segs: u64,
    pub listen_overflows: u64,
    pub listen_drops: u64,
}

pub fn read_net_raw() -> NetRaw {
    let snmp = parse_paired_proc_table(&fs::read_to_string("/proc/net/snmp").unwrap_or_default());
    let netstat =
        parse_paired_proc_table(&fs::read_to_string("/proc/net/netstat").unwrap_or_default());

    NetRaw {
        tcp_out_segs: *snmp.get("Tcp:OutSegs").unwrap_or(&0),
        tcp_retrans_segs: *snmp.get("Tcp:RetransSegs").unwrap_or(&0),
        listen_overflows: *netstat.get("TcpExt:ListenOverflows").unwrap_or(&0),
        listen_drops: *netstat.get("TcpExt:ListenDrops").unwrap_or(&0),
    }
}

pub fn compute_network(before: &NetRaw, after: &NetRaw) -> NetworkMetrics {
    let out_segs = after.tcp_out_segs.saturating_sub(before.tcp_out_segs);
    let retrans = after
        .tcp_retrans_segs
        .saturating_sub(before.tcp_retrans_segs);
    let retrans_pct = if out_segs > 0 {
        (retrans as f64 / out_segs as f64) * 100.0
    } else {
        0.0
    };

    let conntrack_count = fs::read_to_string("/proc/sys/net/netfilter/nf_conntrack_count")
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok());
    let conntrack_max = fs::read_to_string("/proc/sys/net/netfilter/nf_conntrack_max")
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok());
    let conntrack_pct = match (conntrack_count, conntrack_max) {
        (Some(c), Some(m)) if m > 0 => Some((c as f64 / m as f64) * 100.0),
        _ => None,
    };

    NetworkMetrics {
        tcp_out_segs: out_segs,
        tcp_retrans_segs: retrans,
        tcp_retrans_pct: retrans_pct,
        listen_overflows: after
            .listen_overflows
            .saturating_sub(before.listen_overflows),
        listen_drops: after.listen_drops.saturating_sub(before.listen_drops),
        conntrack_count,
        conntrack_max,
        conntrack_pct,
    }
}

/// Parses Linux `/proc/net/snmp` and `/proc/net/netstat` alternating header/value lines.
fn parse_paired_proc_table(content: &str) -> HashMap<String, u64> {
    let mut map = HashMap::new();
    let lines: Vec<&str> = content.lines().collect();
    let mut i = 0;
    while i + 1 < lines.len() {
        let h_parts: Vec<&str> = lines[i].split_whitespace().collect();
        let v_parts: Vec<&str> = lines[i + 1].split_whitespace().collect();
        if !h_parts.is_empty() && h_parts.first() == v_parts.first() {
            let prefix = h_parts[0]; // e.g. "Tcp:"
            for (k, v) in h_parts.iter().skip(1).zip(v_parts.iter().skip(1)) {
                if let Ok(num) = v.parse::<u64>() {
                    map.insert(format!("{prefix}{k}"), num);
                }
            }
            i += 2;
        } else {
            i += 1;
        }
    }
    map
}
