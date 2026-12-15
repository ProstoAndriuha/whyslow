use std::collections::HashMap;
use std::fs;
use std::process::Command;

use crate::model::MemoryMetrics;

#[derive(Debug, Default, Clone)]
pub struct VmstatRaw {
    pub pswpin: u64,
    pub pswpout: u64,
    pub pgscan_direct: u64,
    pub oom_kill: u64,
}

pub fn read_vmstat_raw() -> VmstatRaw {
    let content = fs::read_to_string("/proc/vmstat").unwrap_or_default();
    let mut raw = VmstatRaw::default();
    for line in content.lines() {
        let mut parts = line.split_whitespace();
        let (Some(k), Some(v)) = (parts.next(), parts.next()) else {
            continue;
        };
        let val = v.parse::<u64>().unwrap_or(0);
        match k {
            "pswpin" => raw.pswpin = val,
            "pswpout" => raw.pswpout = val,
            "pgscan_direct" => raw.pgscan_direct = val,
            "oom_kill" => raw.oom_kill = val,
            _ => {}
        }
    }
    raw
}

pub fn compute_memory(before: &VmstatRaw, after: &VmstatRaw) -> MemoryMetrics {
    let meminfo = parse_meminfo(&fs::read_to_string("/proc/meminfo").unwrap_or_default());
    let total_kb = *meminfo.get("MemTotal").unwrap_or(&0);
    let avail_kb = *meminfo
        .get("MemAvailable")
        .or_else(|| meminfo.get("MemFree"))
        .unwrap_or(&0);
    let swap_total_kb = *meminfo.get("SwapTotal").unwrap_or(&0);
    let swap_free_kb = *meminfo.get("SwapFree").unwrap_or(&0);

    let used_pct = if total_kb > 0 {
        ((total_kb.saturating_sub(avail_kb)) as f64 / total_kb as f64) * 100.0
    } else {
        0.0
    };

    MemoryMetrics {
        total_mb: total_kb / 1024,
        available_mb: avail_kb / 1024,
        used_pct,
        swap_total_mb: swap_total_kb / 1024,
        swap_used_mb: swap_total_kb.saturating_sub(swap_free_kb) / 1024,
        swap_in_pages: after.pswpin.saturating_sub(before.pswpin),
        swap_out_pages: after.pswpout.saturating_sub(before.pswpout),
        direct_reclaim_scans: after.pgscan_direct.saturating_sub(before.pgscan_direct),
        oom_kills_window: after.oom_kill.saturating_sub(before.oom_kill),
        recent_oom_lines: read_recent_oom_kills(),
    }
}

fn parse_meminfo(content: &str) -> HashMap<String, u64> {
    let mut map = HashMap::new();
    for line in content.lines() {
        if let Some((k, rest)) = line.split_once(':') {
            if let Some(num) = rest.split_whitespace().next() {
                if let Ok(v) = num.parse::<u64>() {
                    map.insert(k.trim().to_string(), v);
                }
            }
        }
    }
    map
}

fn read_recent_oom_kills() -> Vec<String> {
    // Best-effort check of kernel ring buffer for OOM killer lines.
    let output = Command::new("dmesg").args(["-T"]).output();
    let Ok(out) = output else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let mut matches: Vec<String> = text
        .lines()
        .filter(|l| l.contains("Out of memory: Killed process") || l.contains("oom-kill:"))
        .map(|l| l.trim().to_string())
        .collect();
    if matches.len() > 3 {
        matches = matches.split_off(matches.len() - 3);
    }
    matches
}
