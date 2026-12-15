# Changelog

All notable changes to `whyslow` will be documented in this file.

## [0.1.0] - 2026-12-15

### Added
- Pure-Rust Aya eBPF kernel probes (`sched_wakeup`/`sched_switch` runqueue latency, `block_rq_issue`/`block_rq_complete` disk latency, `tcp_retransmit_skb` TCP retransmissions, and UDP/53 DNS latency) with in-kernel `PerCpuArray` histogram aggregation.
- Zero-dependency `/proc`, PSI (`/proc/pressure/*`), `cgroup v2`/`v1` CPU throttling, Docker container name resolution, disk/inode usage, OOM killer detection, and `nf_conntrack` telemetry collectors.
- Graceful fallback to `/proc` + PSI + cgroup mode when run without root/`CAP_BPF` or on kernels without BTF.
- Modular `RuleEngine` diagnosing VPS CPU Steal (noisy neighbor), Docker CPU throttling, scheduler saturation, disk I/O latency, memory pressure/OOM, TCP loss, DNS latency, and conntrack exhaustion.
- Terminal, single-file dark-mode HTML (`--html`), JSON (`--json`), and Markdown (`--md`) reporters, plus CI exit codes (`--fail-on warn|critical`).
