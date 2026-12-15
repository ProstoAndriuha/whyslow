use std::collections::HashMap;
use std::ffi::CString;
use std::fs;

use crate::model::{DiskDeviceStats, DiskMetrics, MountUsage};

#[derive(Debug, Default, Clone)]
pub struct DiskRaw {
    pub reads: u64,
    pub read_ms: u64,
    pub writes: u64,
    pub write_ms: u64,
    pub io_ms: u64,
}

pub fn read_diskstats_raw() -> HashMap<String, DiskRaw> {
    let content = fs::read_to_string("/proc/diskstats").unwrap_or_default();
    let mut map = HashMap::new();
    for line in content.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 14 {
            continue;
        }
        let name = parts[2];
        // Skip loop, ram, and dm/partition noise when whole device exists; keep real block devices
        if name.starts_with("loop") || name.starts_with("ram") || name.starts_with("zram") {
            continue;
        }
        // Only whole disks (nvme0n1, vda, sda, xvda) or dm-X
        let is_partition =
            (name.starts_with("sd") || name.starts_with("vd") || name.starts_with("xvd"))
                && name.chars().last().is_some_and(|c| c.is_ascii_digit());
        let is_nvme_part = name.starts_with("nvme") && name.contains('p');
        if is_partition || is_nvme_part {
            continue;
        }

        let reads = parts[3].parse::<u64>().unwrap_or(0);
        let read_ms = parts[6].parse::<u64>().unwrap_or(0);
        let writes = parts[7].parse::<u64>().unwrap_or(0);
        let write_ms = parts[10].parse::<u64>().unwrap_or(0);
        let io_ms = parts[12].parse::<u64>().unwrap_or(0);
        map.insert(
            name.to_string(),
            DiskRaw {
                reads,
                read_ms,
                writes,
                write_ms,
                io_ms,
            },
        );
    }
    map
}

pub fn compute_disk(
    before: &HashMap<String, DiskRaw>,
    after: &HashMap<String, DiskRaw>,
    elapsed_secs: f64,
) -> DiskMetrics {
    let window_ms = (elapsed_secs * 1000.0).max(1.0);
    let mut devices = Vec::new();
    for (name, a) in after {
        let b = before.get(name).cloned().unwrap_or_default();
        let d_reads = a.reads.saturating_sub(b.reads);
        let d_writes = a.writes.saturating_sub(b.writes);
        let d_ops = d_reads + d_writes;
        let d_wait_ms = a.read_ms.saturating_sub(b.read_ms) + a.write_ms.saturating_sub(b.write_ms);
        let d_io_ms = a.io_ms.saturating_sub(b.io_ms);
        if d_ops == 0 && d_io_ms == 0 {
            continue;
        }
        let avg_await_ms = if d_ops > 0 {
            d_wait_ms as f64 / d_ops as f64
        } else {
            0.0
        };
        let busy_pct = ((d_io_ms as f64 / window_ms) * 100.0).min(100.0);
        devices.push(DiskDeviceStats {
            name: name.clone(),
            reads: d_reads,
            writes: d_writes,
            avg_await_ms,
            busy_pct,
        });
    }
    devices.sort_by(|a, b| {
        b.busy_pct
            .partial_cmp(&a.busy_pct)
            .unwrap_or(std::cmp::Ordering::Equal)
    });

    DiskMetrics {
        devices,
        mounts: read_mount_usage(),
    }
}

fn read_mount_usage() -> Vec<MountUsage> {
    let content = fs::read_to_string("/proc/mounts").unwrap_or_default();
    let mut seen = std::collections::HashSet::new();
    let mut mounts = Vec::new();

    for line in content.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 3 {
            continue;
        }
        let dev = parts[0];
        let mp = parts[1];
        let fs_type = parts[2];

        if !dev.starts_with('/') {
            continue;
        }
        if matches!(
            fs_type,
            "squashfs" | "tmpfs" | "devtmpfs" | "overlay" | "proc" | "sysfs" | "cgroup2"
        ) {
            continue;
        }
        if !seen.insert(mp.to_string()) {
            continue;
        }
        if let Some(usage) = statvfs_mount(mp, fs_type) {
            mounts.push(usage);
        }
    }
    mounts.sort_by(|a, b| {
        b.used_pct
            .partial_cmp(&a.used_pct)
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    mounts
}

fn statvfs_mount(mountpoint: &str, fs_type: &str) -> Option<MountUsage> {
    let c_path = CString::new(mountpoint).ok()?;
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statvfs(c_path.as_ptr(), &mut st) };
    if rc != 0 || st.f_blocks == 0 {
        return None;
    }
    let frsize = if st.f_frsize > 0 {
        st.f_frsize as f64
    } else {
        st.f_bsize as f64
    };
    let total_bytes = (st.f_blocks as f64) * frsize;
    let avail_bytes = (st.f_bavail as f64) * frsize;
    let free_bytes = (st.f_bfree as f64) * frsize;
    let used_pct = if total_bytes > 0.0 {
        ((total_bytes - free_bytes) / total_bytes) * 100.0
    } else {
        0.0
    };
    let inode_used_pct = if st.f_files > 0 {
        ((st.f_files.saturating_sub(st.f_ffree)) as f64 / st.f_files as f64) * 100.0
    } else {
        0.0
    };

    Some(MountUsage {
        mountpoint: mountpoint.to_string(),
        fs_type: fs_type.to_string(),
        used_pct,
        inode_used_pct,
        avail_gb: avail_bytes / (1024.0 * 1024.0 * 1024.0),
    })
}
