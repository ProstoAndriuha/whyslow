# Roadmap

This document outlines the planned direction for **`whyslow`**. Community feedback and contributions are welcome — check the open [GitHub Issues](https://github.com/ProstoAndriuha/whyslow/issues) (especially `good first issue` and `help wanted`) to get involved.

## v0.1.x — Foundation (Current)
- [x] Pure-Rust Aya eBPF probes (`sched`, `block`, `tcp_retransmit_skb`, UDP/53 DNS) with in-kernel `PerCpuArray` aggregation
- [x] Hybrid `/proc`, PSI, `cgroup v2`/`v1` CPU throttling, Docker name resolution, disk/inode, OOM, and `nf_conntrack` collectors
- [x] Graceful fallback when run without root/`CAP_BPF` or BTF
- [x] Terminal, self-contained HTML (`--html`), Markdown (`--md`), and JSON (`--json`) reports
- [x] Static `x86_64-unknown-linux-musl` binary release

## v0.2.0 — Broader Hardware & Richer Diagnostics
- [ ] **ARM64 (`aarch64-unknown-linux-musl`)** static release binaries (Hetzner CAX, AWS Graviton, Oracle ARM, Raspberry Pi)
- [ ] **ASCII latency histograms (`--hist`)** in terminal output for `runqlat`, `biolatency`, and DNS
- [ ] **TCP `TIME_WAIT` & ephemeral port exhaustion** rule (`ip_local_port_range` saturation)
- [ ] **eBPF `oom:mark_victim` tracepoint** for real-time, container-attributed OOM detection without `dmesg`
- [ ] **Kubernetes pod name resolution** (CRI/containerd cgroup parsing alongside Docker)

## v0.3.0 — Cross-Platform, Remote SSH & Before/After Verification
- [ ] **Remote SSH mode (`whyslow --ssh user@host`)** — run `whyslow` from macOS, Windows, or Linux to diagnose any remote Linux VPS with full eBPF and render the HTML/terminal report locally
- [ ] **Native macOS support (Apple Silicon & Intel)** — local diagnostics via Mach/sysctl/IOKit (CPU, Memory Pressure, swap thrashing, thermal throttling, disk, TCP)
- [ ] **Native Windows support (`x86_64`)** — local diagnostics via Win32/PDH Performance Counters (CPU, RAM/pagefile, PhysicalDisk queue & latency, TCP retransmits)
- [ ] **`whyslow diff before.json after.json`** — compare two snapshots before and after a tuning/code change to verify the fix
- [ ] **Off-CPU / mutex contention probe** (`sched_switch` blocked state attribution)
- [ ] **DNS over TCP & `systemd-resolved` / `getaddrinfo` uprobe** fallback for non-UDP/53 resolvers
- [ ] **MCP server mode (`whyslow --mcp`)** so AI coding/ops agents can run safe read-only triage directly

## Non-Goals
- `whyslow` will **never** become a heavy always-on daemon or require an external database.
- `whyslow` will **never** mutate kernel sysctls, kill processes, or auto-apply fixes without explicit user action.
