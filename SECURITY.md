# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `0.1.x` | Yes |

## Security Model

`whyslow` is a **read-only** diagnostic tool:
- It never modifies kernel tunables, sysctls, cgroups, or container configurations.
- eBPF probes only read tracepoint metadata (PIDs, comm, timestamps, ports, block device IDs) and aggregate histograms inside in-kernel maps.
- No telemetry leaves your machine; reports are printed locally or written to a local file you specify.

## Reporting a Vulnerability

If you discover a security vulnerability (for example, an eBPF verifier issue, memory safety bug, or privilege escalation vector), please **do not** open a public issue. Instead, report it privately via GitHub Security Advisories on this repository. We will acknowledge reports within 48 hours.
