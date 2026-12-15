use std::collections::HashMap;
use std::fs;
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::model::CgroupThrottle;

#[derive(Debug, Default, Clone)]
pub struct CgroupCpuRaw {
    pub nr_periods: u64,
    pub nr_throttled: u64,
    pub throttled_usec: u64,
}

/// Recursively scan cgroup v2 (`/sys/fs/cgroup`) or v1 (`/sys/fs/cgroup/cpu`) for `cpu.stat`.
pub fn scan_cgroup_cpu_stats() -> HashMap<String, CgroupCpuRaw> {
    let mut out = HashMap::new();
    let v2_root = Path::new("/sys/fs/cgroup");
    let v1_cpu = Path::new("/sys/fs/cgroup/cpu");

    if v2_root.join("cgroup.controllers").exists() {
        walk_cgroup_dir(v2_root, v2_root, 0, &mut out);
    } else if v1_cpu.exists() {
        walk_cgroup_dir(v1_cpu, v1_cpu, 0, &mut out);
    }
    out
}

fn walk_cgroup_dir(root: &Path, dir: &Path, depth: usize, out: &mut HashMap<String, CgroupCpuRaw>) {
    if depth > 6 {
        return;
    }
    let stat_path = dir.join("cpu.stat");
    if let Ok(content) = fs::read_to_string(&stat_path) {
        let raw = parse_cpu_stat(&content);
        if raw.nr_periods > 0 || raw.nr_throttled > 0 {
            let rel = dir
                .strip_prefix(root)
                .ok()
                .map(|p| format!("/{}", p.display()))
                .unwrap_or_else(|| "/".to_string());
            if rel != "/" {
                out.insert(rel, raw);
            }
        }
    }
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            let path: PathBuf = entry.path();
            if path.is_dir() {
                walk_cgroup_dir(root, &path, depth + 1, out);
            }
        }
    }
}

pub fn parse_cpu_stat(content: &str) -> CgroupCpuRaw {
    let mut raw = CgroupCpuRaw::default();
    for line in content.lines() {
        let mut parts = line.split_whitespace();
        let (Some(k), Some(v)) = (parts.next(), parts.next()) else {
            continue;
        };
        let val = v.parse::<u64>().unwrap_or(0);
        match k {
            "nr_periods" => raw.nr_periods = val,
            "nr_throttled" => raw.nr_throttled = val,
            "throttled_usec" => raw.throttled_usec = val,
            "throttled_time" => raw.throttled_usec = val / 1000, // cgroup v1 reports nanoseconds
            _ => {}
        }
    }
    raw
}

pub fn compute_throttles(
    before: &HashMap<String, CgroupCpuRaw>,
    after: &HashMap<String, CgroupCpuRaw>,
    docker_names: &HashMap<String, String>,
    top_n: usize,
) -> Vec<CgroupThrottle> {
    let mut results = Vec::new();
    for (path, a) in after {
        let b = before.get(path).cloned().unwrap_or_default();
        let d_periods = a.nr_periods.saturating_sub(b.nr_periods);
        let d_throttled = a.nr_throttled.saturating_sub(b.nr_throttled);
        let d_usec = a.throttled_usec.saturating_sub(b.throttled_usec);
        if d_throttled == 0 && d_usec == 0 {
            continue;
        }
        let throttled_pct = if d_periods > 0 {
            (d_throttled as f64 / d_periods as f64) * 100.0
        } else {
            0.0
        };
        let (name, is_container) = friendly_cgroup_name(path, docker_names);
        results.push(CgroupThrottle {
            name,
            cgroup_path: path.clone(),
            is_container,
            delta_periods: d_periods,
            delta_throttled: d_throttled,
            delta_throttled_ms: d_usec as f64 / 1000.0,
            throttled_pct,
        });
    }
    results.sort_by(|a, b| {
        b.delta_throttled_ms
            .partial_cmp(&a.delta_throttled_ms)
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    results.truncate(top_n);
    results
}

/// Resolve container ID prefixes (12-char and 64-char) -> human container name via Docker Unix socket.
pub fn resolve_docker_container_names() -> HashMap<String, String> {
    let mut map = HashMap::new();
    let Ok(mut stream) = UnixStream::connect("/var/run/docker.sock") else {
        return map;
    };
    let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(500)));
    let req = "GET /containers/json HTTP/1.0\r\nHost: localhost\r\n\r\n";
    if stream.write_all(req.as_bytes()).is_err() {
        return map;
    }
    let mut buf = String::new();
    if stream.read_to_string(&mut buf).is_err() {
        return map;
    }
    let Some((_, body)) = buf.split_once("\r\n\r\n") else {
        return map;
    };
    let Ok(json) = serde_json::from_str::<serde_json::Value>(body) else {
        return map;
    };
    if let Some(arr) = json.as_array() {
        for item in arr {
            let id = item.get("Id").and_then(|v| v.as_str()).unwrap_or("");
            let name = item
                .get("Names")
                .and_then(|v| v.as_array())
                .and_then(|a| a.first())
                .and_then(|v| v.as_str())
                .map(|s| s.trim_start_matches('/').to_string())
                .unwrap_or_default();
            if !id.is_empty() && !name.is_empty() {
                map.insert(id.to_string(), name.clone());
                if id.len() >= 12 {
                    map.insert(id[..12].to_string(), name);
                }
            }
        }
    }
    map
}

pub fn container_for_pid(pid: u32, docker_names: &HashMap<String, String>) -> Option<String> {
    let content = fs::read_to_string(format!("/proc/{pid}/cgroup")).ok()?;
    for line in content.lines() {
        if let Some(id) = extract_container_id(line) {
            if let Some(name) = docker_names
                .get(&id)
                .or_else(|| docker_names.get(&id[..12]))
            {
                return Some(name.clone());
            }
            return Some(format!("container:{}", &id[..12]));
        }
    }
    None
}

fn friendly_cgroup_name(path: &str, docker_names: &HashMap<String, String>) -> (String, bool) {
    if let Some(id) = extract_container_id(path) {
        if let Some(name) = docker_names
            .get(&id)
            .or_else(|| docker_names.get(&id[..12]))
        {
            return (name.clone(), true);
        }
        return (format!("container:{}", &id[..12]), true);
    }
    let leaf = path.rsplit('/').next().unwrap_or(path).to_string();
    (leaf, false)
}

fn extract_container_id(text: &str) -> Option<String> {
    for part in text.split(['/', '-', '.', ':']) {
        if part.len() == 64 && part.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Some(part.to_string());
        }
    }
    None
}
