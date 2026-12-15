---
name: New diagnostic rule
about: Propose a new root-cause rule for the RuleEngine
labels: enhancement, good first issue
---

### Bottleneck to Detect
Example: Linux conntrack exhaustion, TCP TIME_WAIT saturation, NVMe thermal throttling, etc.

### Signals / Metrics Required
- Which `/proc`, `/sys`, or eBPF tracepoint exposes this?
- Suggested `Warn` and `Critical` thresholds:

### Suggested Action Message
What should `whyslow` advise the user to check or fix?
