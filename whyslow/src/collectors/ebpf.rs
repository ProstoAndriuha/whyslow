use std::collections::HashMap as StdHashMap;

use aya::maps::{HashMap as BpfHashMap, PerCpuArray};
use aya::programs::TracePoint;
use aya::{include_bytes_aligned, Ebpf};
use whyslow_common::{DnsStats, LatencyStats, ProcKey, RetransKey, HIST_BUCKETS};

use crate::collectors::cgroup::container_for_pid;
use crate::model::{EbpfMetrics, LatencyHistogram, ProcLatency, RetransOffender};

static EBPF_ELF: &[u8] = include_bytes_aligned!(concat!(env!("OUT_DIR"), "/whyslow-ebpf.elf"));

pub struct EbpfSession {
    bpf: Option<Ebpf>,
    attached: Vec<String>,
    warnings: Vec<String>,
    note: String,
}

impl EbpfSession {
    pub fn disabled(reason: &str) -> Self {
        Self {
            bpf: None,
            attached: Vec::new(),
            warnings: Vec::new(),
            note: reason.to_string(),
        }
    }

    pub fn start() -> Self {
        if EBPF_ELF.is_empty() {
            return Self::disabled("compiled without embedded eBPF bytecode (/proc+PSI fallback)");
        }

        // Bump RLIMIT_MEMLOCK for older kernels (e.g. Linux 5.4) so eBPF maps can allocate cleanly.
        bump_memlock_rlimit();

        let mut bpf = match Ebpf::load(EBPF_ELF) {
            Ok(b) => b,
            Err(e) => {
                let is_root = unsafe { libc::geteuid() } == 0;
                let msg = format!("{e:?}");
                let hint = if !is_root
                    || msg.contains("Permission denied")
                    || msg.contains("Operation not permitted")
                    || msg.contains("EPERM")
                {
                    "requires root / CAP_BPF (run with sudo for full eBPF probes; using /proc+PSI fallback)"
                        .to_string()
                } else {
                    format!("eBPF load unavailable ({e}); using /proc+PSI fallback")
                };
                return Self::disabled(&hint);
            }
        };

        let probes: &[(&str, &str, &str)] = &[
            ("sched_wakeup", "sched", "sched_wakeup"),
            ("sched_switch", "sched", "sched_switch"),
            ("block_rq_issue", "block", "block_rq_issue"),
            ("block_rq_complete", "block", "block_rq_complete"),
            ("tcp_retransmit_skb", "tcp", "tcp_retransmit_skb"),
            ("sys_enter_sendto", "syscalls", "sys_enter_sendto"),
            ("sys_enter_recvfrom", "syscalls", "sys_enter_recvfrom"),
            ("sys_exit_recvfrom", "syscalls", "sys_exit_recvfrom"),
        ];

        let mut attached = Vec::new();
        let mut warnings = Vec::new();

        for (prog_name, category, tp_name) in probes {
            match attach_tracepoint(&mut bpf, prog_name, category, tp_name) {
                Ok(()) => attached.push(format!("{category}:{tp_name}")),
                Err(err) => warnings.push(format!("probe {category}:{tp_name} skipped: {err}")),
            }
        }

        if attached.is_empty() {
            return Self {
                bpf: None,
                attached,
                warnings,
                note: "no eBPF tracepoints could attach (run with sudo / CAP_BPF)".to_string(),
            };
        }

        let note = format!("eBPF active ({}/{} probes)", attached.len(), probes.len());
        Self {
            bpf: Some(bpf),
            attached,
            warnings,
            note,
        }
    }

    pub fn finish(
        &mut self,
        top_n: usize,
        docker_names: &StdHashMap<String, String>,
    ) -> (EbpfMetrics, String) {
        let Some(bpf) = self.bpf.as_ref() else {
            return (
                EbpfMetrics {
                    active: false,
                    attached_probes: self.attached.clone(),
                    warnings: self.warnings.clone(),
                    ..Default::default()
                },
                self.note.clone(),
            );
        };

        let runq_hist = read_percpu_hist(bpf, "RUNQ_HIST");
        let bio_hist = read_percpu_hist(bpf, "BIO_HIST");
        let dns_hist = read_percpu_hist(bpf, "DNS_HIST");

        let runq_top = read_top_latency_procs(bpf, "RUNQ_PROCS", top_n, docker_names);
        let bio_top = read_top_latency_procs(bpf, "BIO_PROCS", top_n, docker_names);
        let dns_top = read_top_dns_procs(bpf, "DNS_PROCS", top_n, docker_names);

        let tcp_retrans_total = read_percpu_counter(bpf, "TCP_RETRANS_TOTAL");
        let tcp_retrans_top = read_top_retrans(bpf, "TCP_RETRANS_PROCS", top_n);

        let metrics = EbpfMetrics {
            active: true,
            attached_probes: self.attached.clone(),
            warnings: self.warnings.clone(),
            runq_hist,
            runq_top,
            bio_hist,
            bio_top,
            tcp_retrans_total,
            tcp_retrans_top,
            dns_hist,
            dns_top,
        };
        (metrics, self.note.clone())
    }
}

fn attach_tracepoint(
    bpf: &mut Ebpf,
    prog_name: &str,
    category: &str,
    tp_name: &str,
) -> Result<(), String> {
    let prog = bpf
        .program_mut(prog_name)
        .ok_or_else(|| format!("program '{prog_name}' not found"))?;
    let tp: &mut TracePoint = prog.try_into().map_err(|e| format!("{e}"))?;
    tp.load().map_err(|e| format!("load failed: {e}"))?;
    tp.attach(category, tp_name)
        .map_err(|e| format!("attach failed: {e}"))?;
    Ok(())
}

fn read_percpu_hist(bpf: &Ebpf, map_name: &str) -> LatencyHistogram {
    let mut totals = vec![0u64; HIST_BUCKETS];
    let Some(map) = bpf.map(map_name) else {
        return LatencyHistogram::from_buckets(totals);
    };
    let Ok(arr) = PerCpuArray::<_, u64>::try_from(map) else {
        return LatencyHistogram::from_buckets(totals);
    };
    for (i, slot) in totals.iter_mut().enumerate().take(HIST_BUCKETS) {
        if let Ok(vals) = arr.get(&(i as u32), 0) {
            *slot = vals.iter().copied().sum();
        }
    }
    LatencyHistogram::from_buckets(totals)
}

fn read_percpu_counter(bpf: &Ebpf, map_name: &str) -> u64 {
    let Some(map) = bpf.map(map_name) else {
        return 0;
    };
    let Ok(arr) = PerCpuArray::<_, u64>::try_from(map) else {
        return 0;
    };
    arr.get(&0, 0)
        .map(|vals| vals.iter().copied().sum())
        .unwrap_or(0)
}

fn read_top_latency_procs(
    bpf: &Ebpf,
    map_name: &str,
    top_n: usize,
    docker_names: &StdHashMap<String, String>,
) -> Vec<ProcLatency> {
    let Some(map) = bpf.map(map_name) else {
        return Vec::new();
    };
    let Ok(hm) = BpfHashMap::<_, ProcKey, LatencyStats>::try_from(map) else {
        return Vec::new();
    };
    let mut rows: Vec<ProcLatency> = hm
        .iter()
        .flatten()
        .filter(|(_, st)| st.count > 0)
        .map(|(k, st)| ProcLatency {
            pid: k.pid,
            comm: comm_to_string(&k.comm),
            container: container_for_pid(k.pid, docker_names),
            count: st.count,
            avg_us: st.total_us / st.count.max(1),
            max_us: st.max_us,
            total_ms: st.total_us as f64 / 1000.0,
        })
        .collect();
    rows.sort_by(|a, b| {
        b.total_ms
            .partial_cmp(&a.total_ms)
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    rows.truncate(top_n);
    rows
}

fn read_top_dns_procs(
    bpf: &Ebpf,
    map_name: &str,
    top_n: usize,
    docker_names: &StdHashMap<String, String>,
) -> Vec<ProcLatency> {
    let Some(map) = bpf.map(map_name) else {
        return Vec::new();
    };
    let Ok(hm) = BpfHashMap::<_, ProcKey, DnsStats>::try_from(map) else {
        return Vec::new();
    };
    let mut rows: Vec<ProcLatency> = hm
        .iter()
        .flatten()
        .filter(|(_, st)| st.queries > 0)
        .map(|(k, st)| ProcLatency {
            pid: k.pid,
            comm: comm_to_string(&k.comm),
            container: container_for_pid(k.pid, docker_names),
            count: st.queries,
            avg_us: st.total_us / st.queries.max(1),
            max_us: st.max_us,
            total_ms: st.total_us as f64 / 1000.0,
        })
        .collect();
    rows.sort_by_key(|a| std::cmp::Reverse(a.max_us));
    rows.truncate(top_n);
    rows
}

fn read_top_retrans(bpf: &Ebpf, map_name: &str, top_n: usize) -> Vec<RetransOffender> {
    let Some(map) = bpf.map(map_name) else {
        return Vec::new();
    };
    let Ok(hm) = BpfHashMap::<_, RetransKey, u64>::try_from(map) else {
        return Vec::new();
    };
    let mut rows: Vec<RetransOffender> = hm
        .iter()
        .flatten()
        .map(|(k, count)| RetransOffender {
            pid: k.pid,
            comm: comm_to_string(&k.comm),
            dport: k.dport,
            count,
        })
        .collect();
    rows.sort_by_key(|a| std::cmp::Reverse(a.count));
    rows.truncate(top_n);
    rows
}

fn comm_to_string(comm: &[u8]) -> String {
    let end = comm.iter().position(|&b| b == 0).unwrap_or(comm.len());
    String::from_utf8_lossy(&comm[..end]).trim().to_string()
}

fn bump_memlock_rlimit() {
    let rlim = libc::rlimit {
        rlim_cur: libc::RLIM_INFINITY,
        rlim_max: libc::RLIM_INFINITY,
    };
    unsafe {
        libc::setrlimit(libc::RLIMIT_MEMLOCK, &rlim);
    }
}
