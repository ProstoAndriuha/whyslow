# `whyslow` — One-Shot eBPF & Linux Kernel Performance Doctor

[![CI](https://github.com/ProstoAndriuha/whyslow/actions/workflows/ci.yml/badge.svg)](https://github.com/ProstoAndriuha/whyslow/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

> **Replaces 10 utilities (`iotop`, `vmstat`, `iostat`, `ss`, `dmesg`, `bcc`) with a single 1.4 MB static binary — finds the real bottleneck on any Linux server or VPS in 10 seconds.**

`htop` and `btop` show *utilization*, not *why your server is slow*. Nobody wants to deploy Prometheus, Grafana, and Parca just to debug a lagging VPS right now.

**`whyslow`** is a zero-dependency, read-only Rust + Aya eBPF CLI that samples kernel tracepoints and modern Linux telemetry (`/proc`, PSI, `cgroup v2`, Docker, `nf_conntrack`) over a short window and prints a **ranked root-cause diagnosis** — with the exact offending process or container.

---

## Example Output

```text
$ sudo whyslow -d 10s

[eBPF] prod-vps-01 | Linux 5.4.0-216-generic | 4 vCPU | 3919 MB RAM | Window: 10.0s
  Probe status: eBPF active (8/8 probes)

═══ DIAGNOSIS (2 issues found) ══════════════════════════════════════════════

[CRITICAL] Disk I/O latency / storage saturation (Disk I/O)
  Evidence:  CPU iowait = 28.4%
  Evidence:  eBPF block I/O latency: p50=4.1ms p95=65.5ms p99=131.1ms (4820 ops)
  Evidence:  IO PSI: some=41.2% full=18.5%
  Culprit:   postgres (PID 1842, container: app-db) — 4190 ops, avg 18.2ms, max 148.0ms
  Action:    Check heavy fsync/write workloads (DB checkpoints, verbose logging, backups) or VPS IOPS throttling.

[WARN] Container / cgroup CPU throttling despite idle host (Cgroup/Docker)
  Evidence:  Host CPU idle = 58.2%, CPU Steal = 0.4%
  Culprit:   container "api-worker" — throttled 64/100 periods (64.0%, 4210ms stalled)
  Action:    Raise the Docker/systemd CPU quota (e.g. --cpus or CPUQuota) — the host has plenty of idle CPU available.

[OK] CPU Steal 0.4% (no noisy neighbor detected)
[OK] Memory: 1457 MB available / 3919 MB total (62.8% used), 0 OOM kills
[OK] Network: 0 TCP retransmits, DNS p95 = 12.1ms
```

---

## Why `whyslow`?

- **Single ~1.4 MB static musl binary** — zero runtime dependencies (no Python, no LLVM, no `libbpf`, not even `glibc`). Copy and run on Alpine, Ubuntu, Debian, RHEL, or Arch.
- **Pure-Rust eBPF (Aya) with in-kernel aggregation** — histograms and per-process stats are aggregated inside `PerCpuArray` / `HashMap` in the kernel (< 0.5% CPU overhead, works even on **Linux 5.4+**).
- **Graceful Fallback** — run without `sudo` or on restricted VPS/OpenVZ kernels without BTF? `whyslow` never crashes; it automatically falls back to `/proc` + PSI + `cgroup v2` diagnostics.
- **VPS-aware rules** — explicitly detects **Hypervisor CPU Steal** ("noisy neighbor"), **Docker CPU throttling despite idle host**, **direct memory reclaim & OOM kills**, **Disk I/O tail latency**, **TCP retransmits / listen drops**, **slow DNS**, and **`nf_conntrack` exhaustion**.
- **Built for humans, CI, and AI agents**:
  - Colored terminal verdict (default)
  - Self-contained single-file dark-mode HTML report (`--html report.html`)
  - Paste-ready Markdown (`--md`) for GitHub issues, Slack, or LLM prompts
  - Structured JSON (`--json`) + CI exit codes (`--fail-on warn|critical`)

---

## 30-Second Quickstart

### Install (Linux x86_64)
```bash
curl -fsSL https://raw.githubusercontent.com/ProstoAndriuha/whyslow/main/scripts/install.sh | sh
```

### Run
```bash
# Full eBPF + kernel telemetry diagnosis (10 seconds)
sudo whyslow -d 10s

# Generate a shareable single-file HTML report
sudo whyslow -d 10s --html report.html

# Output Markdown (paste directly into Slack, GitHub, or Claude/ChatGPT)
sudo whyslow -d 5s --md

# Output JSON for automation / CI gate
sudo whyslow -d 10s --json --fail-on critical

# Unprivileged fallback mode (no root required)
whyslow -d 5s --no-ebpf
```

---

## What It Measures

| Layer | Signals Collected | Root Causes Detected |
| :--- | :--- | :--- |
| **eBPF (`sched`)** | `sched_wakeup` → `sched_switch` runqueue histogram + top PIDs | CPU starvation & scheduler contention |
| **eBPF (`block`)** | `block_rq_issue` → `block_rq_complete` I/O histogram + top PIDs/containers | NVMe/SSD saturation, VPS IOPS throttling |
| **eBPF (`tcp`)** | `tcp_retransmit_skb` per process & destination port | Packet loss, unstable upstream links |
| **eBPF (`syscalls`)** | UDP/53 `sendto`/`recvfrom` latency (works for glibc, musl, Go, Rust) | Slow DNS resolvers, `ndots` / IPv6 timeouts |
| **`/proc/stat`** | CPU `user`, `sys`, `iowait`, **`steal`**, `loadavg` | Hypervisor noisy neighbor on shared VPS |
| **`/proc/pressure/*`** | Exact window PSI (`some` / `full`) for CPU, Memory, IO | True productivity loss vs raw utilization |
| **`cgroup v2/v1` + Docker** | `cpu.stat` (`nr_throttled`, `throttled_usec`) + `/var/run/docker.sock` | Container CPU quota throttling |
| **Memory & Storage** | `/proc/meminfo`, `pgscan_direct`, swap, `dmesg` OOM, `statvfs`, `nf_conntrack` | Swap thrashing, OOM kills, full disk/inodes, conntrack drops |

---

## Building from Source & Roadmap

- See [CONTRIBUTING.md](CONTRIBUTING.md) for both the fast stable-Rust dev workflow (`cargo test`) and the full eBPF + static `musl` build instructions.
- See [ROADMAP.md](ROADMAP.md) and open [`good first issue`](https://github.com/ProstoAndriuha/whyslow/labels/good%20first%20issue) tasks if you'd like to contribute a new diagnostic rule or collector.

## Security & Safety

`whyslow` is strictly **read-only** — it never alters sysctls, processes, or kernel settings, and sends zero data over the network. See [SECURITY.md](SECURITY.md).

## License

MIT — see [LICENSE](LICENSE).
