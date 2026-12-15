#![no_std]

/// Number of log2 latency histogram buckets (in microseconds).
/// Bucket 0:  < 1 us
/// Bucket 1:  1..2 us
/// ...
/// Bucket 10: 512..1024 us (~1 ms)
/// Bucket 14: 8..16 ms
/// Bucket 17: 65..131 ms
/// Bucket 20: 524..1048 ms (~1 s)
/// Bucket 23: >= 4.19 s
pub const HIST_BUCKETS: usize = 24;

/// Maximum length of process comm name captured in kernel space.
pub const TASK_COMM_LEN: usize = 16;

/// Compute log2 histogram bucket index for a duration in microseconds.
#[inline(always)]
pub fn latency_bucket_us(us: u64) -> usize {
    if us == 0 {
        return 0;
    }
    let leading = us.leading_zeros() as usize;
    let bit = 63usize.saturating_sub(leading) + 1;
    if bit >= HIST_BUCKETS {
        HIST_BUCKETS - 1
    } else {
        bit
    }
}

/// Key for per-process latency/event attribution in eBPF maps.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ProcKey {
    pub pid: u32,
    pub _pad: u32,
    pub comm: [u8; TASK_COMM_LEN],
}

/// Aggregated latency stats per process (stored in eBPF HashMap).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct LatencyStats {
    pub count: u64,
    pub total_us: u64,
    pub max_us: u64,
}

/// Aggregated TCP retransmit stats per (pid, destination IPv4, dport).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct RetransKey {
    pub pid: u32,
    pub daddr_v4: u32,
    pub dport: u16,
    pub _pad: u16,
    pub comm: [u8; TASK_COMM_LEN],
}

/// Aggregated DNS query stats per process.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct DnsStats {
    pub queries: u64,
    pub total_us: u64,
    pub max_us: u64,
}

#[cfg(feature = "user")]
unsafe impl aya::Pod for ProcKey {}

#[cfg(feature = "user")]
unsafe impl aya::Pod for LatencyStats {}

#[cfg(feature = "user")]
unsafe impl aya::Pod for RetransKey {}

#[cfg(feature = "user")]
unsafe impl aya::Pod for DnsStats {}
