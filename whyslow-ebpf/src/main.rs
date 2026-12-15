#![no_std]
#![no_main]

use aya_ebpf::{
    helpers::{bpf_get_current_comm, bpf_get_current_pid_tgid, bpf_ktime_get_ns, bpf_probe_read_user},
    macros::{map, tracepoint},
    maps::{HashMap, PerCpuArray},
    programs::TracePointContext,
};
use whyslow_common::{
    latency_bucket_us, DnsStats, LatencyStats, ProcKey, RetransKey, HIST_BUCKETS, TASK_COMM_LEN,
};

// ---------------------------------------------------------------------------
// 1. CPU Runqueue Latency (sched:sched_wakeup -> sched:sched_switch)
// ---------------------------------------------------------------------------

#[map]
static RUNQ_START: HashMap<u32, u64> = HashMap::with_max_entries(16384, 0);

#[map]
static RUNQ_HIST: PerCpuArray<u64> = PerCpuArray::with_max_entries(HIST_BUCKETS as u32, 0);

#[map]
static RUNQ_PROCS: HashMap<ProcKey, LatencyStats> = HashMap::with_max_entries(1024, 0);

#[tracepoint]
pub fn sched_wakeup(ctx: TracePointContext) -> u32 {
    let _ = try_sched_wakeup(ctx);
    0
}

#[inline(always)]
fn try_sched_wakeup(ctx: TracePointContext) -> Result<(), i64> {
    // sched_wakeup format (stable since Linux 2.6):
    // offset 8:  char comm[16]
    // offset 24: pid_t pid (i32)
    let pid: u32 = unsafe { ctx.read_at::<u32>(24)? };
    if pid == 0 {
        return Ok(());
    }
    let now = unsafe { bpf_ktime_get_ns() };
    let _ = RUNQ_START.insert(&pid, &now, 0);
    Ok(())
}

#[tracepoint]
pub fn sched_switch(ctx: TracePointContext) -> u32 {
    let _ = try_sched_switch(ctx);
    0
}

#[inline(always)]
fn try_sched_switch(ctx: TracePointContext) -> Result<(), i64> {
    // sched_switch format (64-bit, stable across Linux 4.x - 7.x):
    // offset 40: char next_comm[16]
    // offset 56: pid_t next_pid (i32)
    let next_pid: u32 = unsafe { ctx.read_at::<u32>(56)? };
    if next_pid == 0 {
        return Ok(());
    }
    let start_ns = match unsafe { RUNQ_START.get(&next_pid) } {
        Some(ts) => *ts,
        None => return Ok(()),
    };
    let _ = RUNQ_START.remove(&next_pid);

    let now = unsafe { bpf_ktime_get_ns() };
    if now <= start_ns {
        return Ok(());
    }
    let delta_us = (now - start_ns) / 1000;
    let bucket = latency_bucket_us(delta_us) as u32;
    if let Some(slot) = RUNQ_HIST.get_ptr_mut(bucket) {
        unsafe { *slot += 1 };
    }

    // Track per-process runqueue delays when latency >= 1ms to keep map tight
    if delta_us >= 1000 {
        let comm: [u8; TASK_COMM_LEN] = unsafe { ctx.read_at::<[u8; TASK_COMM_LEN]>(40)? };
        let key = ProcKey {
            pid: next_pid,
            _pad: 0,
            comm,
        };
        update_latency_stats(&RUNQ_PROCS, &key, delta_us);
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// 2. Block I/O Latency (block:block_rq_issue -> block:block_rq_complete)
// ---------------------------------------------------------------------------

#[repr(C)]
#[derive(Clone, Copy)]
struct BioKey {
    dev: u32,
    _pad: u32,
    sector: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct BioStart {
    ts: u64,
    pid: u32,
    _pad: u32,
    comm: [u8; TASK_COMM_LEN],
}

#[map]
static BIO_START: HashMap<BioKey, BioStart> = HashMap::with_max_entries(16384, 0);

#[map]
static BIO_HIST: PerCpuArray<u64> = PerCpuArray::with_max_entries(HIST_BUCKETS as u32, 0);

#[map]
static BIO_PROCS: HashMap<ProcKey, LatencyStats> = HashMap::with_max_entries(1024, 0);

#[tracepoint]
pub fn block_rq_issue(ctx: TracePointContext) -> u32 {
    let _ = try_block_rq_issue(ctx);
    0
}

#[inline(always)]
fn try_block_rq_issue(ctx: TracePointContext) -> Result<(), i64> {
    // block_rq_issue format:
    // offset 8:  dev_t dev (u32)
    // offset 16: sector_t sector (u64)
    let dev: u32 = unsafe { ctx.read_at::<u32>(8)? };
    let sector: u64 = unsafe { ctx.read_at::<u64>(16)? };
    let pid = (bpf_get_current_pid_tgid() >> 32) as u32;
    let comm = bpf_get_current_comm().unwrap_or([0u8; TASK_COMM_LEN]);
    let key = BioKey {
        dev,
        _pad: 0,
        sector,
    };
    let val = BioStart {
        ts: unsafe { bpf_ktime_get_ns() },
        pid,
        _pad: 0,
        comm,
    };
    let _ = BIO_START.insert(&key, &val, 0);
    Ok(())
}

#[tracepoint]
pub fn block_rq_complete(ctx: TracePointContext) -> u32 {
    let _ = try_block_rq_complete(ctx);
    0
}

#[inline(always)]
fn try_block_rq_complete(ctx: TracePointContext) -> Result<(), i64> {
    // block_rq_complete format:
    // offset 8:  dev_t dev (u32)
    // offset 16: sector_t sector (u64)
    let dev: u32 = unsafe { ctx.read_at::<u32>(8)? };
    let sector: u64 = unsafe { ctx.read_at::<u64>(16)? };
    let key = BioKey {
        dev,
        _pad: 0,
        sector,
    };
    let start = match unsafe { BIO_START.get(&key) } {
        Some(v) => *v,
        None => return Ok(()),
    };
    let _ = BIO_START.remove(&key);

    let now = unsafe { bpf_ktime_get_ns() };
    if now <= start.ts {
        return Ok(());
    }
    let delta_us = (now - start.ts) / 1000;
    let bucket = latency_bucket_us(delta_us) as u32;
    if let Some(slot) = BIO_HIST.get_ptr_mut(bucket) {
        unsafe { *slot += 1 };
    }

    let pkey = ProcKey {
        pid: start.pid,
        _pad: 0,
        comm: start.comm,
    };
    update_latency_stats(&BIO_PROCS, &pkey, delta_us);
    Ok(())
}

// ---------------------------------------------------------------------------
// 3. TCP Retransmits (tcp:tcp_retransmit_skb)
// ---------------------------------------------------------------------------

#[map]
static TCP_RETRANS_TOTAL: PerCpuArray<u64> = PerCpuArray::with_max_entries(1, 0);

#[map]
static TCP_RETRANS_PROCS: HashMap<RetransKey, u64> = HashMap::with_max_entries(1024, 0);

#[tracepoint]
pub fn tcp_retransmit_skb(ctx: TracePointContext) -> u32 {
    let _ = try_tcp_retransmit_skb(ctx);
    0
}

#[inline(always)]
fn try_tcp_retransmit_skb(ctx: TracePointContext) -> Result<(), i64> {
    if let Some(slot) = TCP_RETRANS_TOTAL.get_ptr_mut(0) {
        unsafe { *slot += 1 };
    }

    // tcp_retransmit_skb format (Linux 4.16 - 7.x):
    // offset 28: __u16 sport
    // offset 30: __u16 dport
    let dport: u16 = unsafe { ctx.read_at::<u16>(30).unwrap_or(0) };
    let pid = (bpf_get_current_pid_tgid() >> 32) as u32;
    let comm = bpf_get_current_comm().unwrap_or([0u8; TASK_COMM_LEN]);
    let key = RetransKey {
        pid,
        daddr_v4: 0,
        dport,
        _pad: 0,
        comm,
    };
    if let Some(cnt) = TCP_RETRANS_PROCS.get_ptr_mut(&key) {
        unsafe { *cnt += 1 };
    } else {
        let one: u64 = 1;
        let _ = TCP_RETRANS_PROCS.insert(&key, &one, 0);
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// 4. DNS Latency (UDP port 53 via POSIX syscall ABI — works for glibc/musl/Go)
// ---------------------------------------------------------------------------

#[repr(C)]
#[derive(Clone, Copy)]
struct SockKey {
    tgid: u32,
    fd: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct SockAddrInPrefix {
    sin_family: u16,
    sin_port: u16,
}

#[map]
static DNS_INFLIGHT: HashMap<SockKey, u64> = HashMap::with_max_entries(4096, 0);

#[map]
static DNS_RECV_FD: HashMap<u32, u32> = HashMap::with_max_entries(4096, 0);

#[map]
static DNS_HIST: PerCpuArray<u64> = PerCpuArray::with_max_entries(HIST_BUCKETS as u32, 0);

#[map]
static DNS_PROCS: HashMap<ProcKey, DnsStats> = HashMap::with_max_entries(512, 0);

#[tracepoint]
pub fn sys_enter_sendto(ctx: TracePointContext) -> u32 {
    let _ = try_sys_enter_sendto(ctx);
    0
}

#[inline(always)]
fn try_sys_enter_sendto(ctx: TracePointContext) -> Result<(), i64> {
    // sys_enter_sendto tracepoint layout (64-bit):
    // offset 16: fd (u64)
    // offset 48: addr (u64 pointer to struct sockaddr)
    let fd: u64 = unsafe { ctx.read_at::<u64>(16)? };
    let addr_ptr: u64 = unsafe { ctx.read_at::<u64>(48)? };
    if addr_ptr == 0 {
        return Ok(());
    }
    let sa: SockAddrInPrefix =
        unsafe { bpf_probe_read_user(addr_ptr as *const SockAddrInPrefix)? };
    // AF_INET == 2, AF_INET6 == 10; port 53 in network byte order (big-endian) == 0x3500 on LE
    let is_ip = sa.sin_family == 2 || sa.sin_family == 10;
    let is_dns_port = u16::from_be(sa.sin_port) == 53;
    if !is_ip || !is_dns_port {
        return Ok(());
    }

    let tgid = (bpf_get_current_pid_tgid() >> 32) as u32;
    let key = SockKey {
        tgid,
        fd: fd as u32,
    };
    let now = unsafe { bpf_ktime_get_ns() };
    let _ = DNS_INFLIGHT.insert(&key, &now, 0);
    Ok(())
}

#[tracepoint]
pub fn sys_enter_recvfrom(ctx: TracePointContext) -> u32 {
    let _ = try_sys_enter_recvfrom(ctx);
    0
}

#[inline(always)]
fn try_sys_enter_recvfrom(ctx: TracePointContext) -> Result<(), i64> {
    let fd: u64 = unsafe { ctx.read_at::<u64>(16)? };
    let pid_tgid = bpf_get_current_pid_tgid();
    let tid = pid_tgid as u32;
    let tgid = (pid_tgid >> 32) as u32;
    let key = SockKey {
        tgid,
        fd: fd as u32,
    };
    if unsafe { DNS_INFLIGHT.get(&key) }.is_some() {
        let fd32 = fd as u32;
        let _ = DNS_RECV_FD.insert(&tid, &fd32, 0);
    }
    Ok(())
}

#[tracepoint]
pub fn sys_exit_recvfrom(ctx: TracePointContext) -> u32 {
    let _ = try_sys_exit_recvfrom(ctx);
    0
}

#[inline(always)]
fn try_sys_exit_recvfrom(ctx: TracePointContext) -> Result<(), i64> {
    let ret: i64 = unsafe { ctx.read_at::<i64>(16)? };
    let pid_tgid = bpf_get_current_pid_tgid();
    let tid = pid_tgid as u32;
    let tgid = (pid_tgid >> 32) as u32;

    let fd = match unsafe { DNS_RECV_FD.get(&tid) } {
        Some(f) => *f,
        None => return Ok(()),
    };
    let _ = DNS_RECV_FD.remove(&tid);
    if ret <= 0 {
        return Ok(());
    }

    let key = SockKey { tgid, fd };
    let start_ns = match unsafe { DNS_INFLIGHT.get(&key) } {
        Some(ts) => *ts,
        None => return Ok(()),
    };
    let _ = DNS_INFLIGHT.remove(&key);

    let now = unsafe { bpf_ktime_get_ns() };
    if now <= start_ns {
        return Ok(());
    }
    let delta_us = (now - start_ns) / 1000;
    let bucket = latency_bucket_us(delta_us) as u32;
    if let Some(slot) = DNS_HIST.get_ptr_mut(bucket) {
        unsafe { *slot += 1 };
    }

    let comm = bpf_get_current_comm().unwrap_or([0u8; TASK_COMM_LEN]);
    let pkey = ProcKey {
        pid: tgid,
        _pad: 0,
        comm,
    };
    if let Some(st) = DNS_PROCS.get_ptr_mut(&pkey) {
        unsafe {
            (*st).queries += 1;
            (*st).total_us += delta_us;
            if delta_us > (*st).max_us {
                (*st).max_us = delta_us;
            }
        }
    } else {
        let st = DnsStats {
            queries: 1,
            total_us: delta_us,
            max_us: delta_us,
        };
        let _ = DNS_PROCS.insert(&pkey, &st, 0);
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

#[inline(always)]
fn update_latency_stats(map: &HashMap<ProcKey, LatencyStats>, key: &ProcKey, delta_us: u64) {
    if let Some(st) = map.get_ptr_mut(key) {
        unsafe {
            (*st).count += 1;
            (*st).total_us += delta_us;
            if delta_us > (*st).max_us {
                (*st).max_us = delta_us;
            }
        }
    } else {
        let st = LatencyStats {
            count: 1,
            total_us: delta_us,
            max_us: delta_us,
        };
        let _ = map.insert(key, &st, 0);
    }
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}
