use crate::model::{Finding, Severity, TelemetrySnapshot};
use crate::rules::DiagnosticRule;

pub struct CpuThrottleRule;

impl DiagnosticRule for CpuThrottleRule {
    fn id(&self) -> &'static str {
        "cpu_throttle"
    }

    fn evaluate(&self, snap: &TelemetrySnapshot) -> Vec<Finding> {
        let significant: Vec<_> = snap
            .cgroup_throttles
            .iter()
            .filter(|c| {
                c.delta_throttled_ms >= 100.0
                    && (c.throttled_pct >= 15.0 || c.delta_throttled_ms >= 300.0)
            })
            .collect();

        if significant.is_empty() {
            return Vec::new();
        }

        let worst = significant[0];
        let severity = if (worst.throttled_pct >= 35.0 && worst.delta_throttled_ms >= 500.0)
            || worst.delta_throttled_ms >= 1500.0
        {
            Severity::Critical
        } else {
            Severity::Warn
        };

        let host_idle = snap.cpu.idle_pct;
        let title = if host_idle >= 30.0 {
            "Container / cgroup CPU throttling despite idle host".to_string()
        } else {
            "Container / cgroup CPU throttling under host load".to_string()
        };

        let culprits = significant
            .iter()
            .map(|c| {
                let kind = if c.is_container {
                    "container"
                } else {
                    "cgroup"
                };
                format!(
                    "{kind} \"{}\" — throttled {}/{} periods ({:.1}%, {:.0}ms stalled)",
                    c.name,
                    c.delta_throttled,
                    c.delta_periods,
                    c.throttled_pct,
                    c.delta_throttled_ms
                )
            })
            .collect();

        let action = if host_idle >= 30.0 {
            "Raise the Docker/systemd CPU quota (e.g. --cpus or CPUQuota) — the host has plenty of idle CPU available."
        } else {
            "Raise CPU limits or scale horizontally; both the cgroup quota and host CPU are under pressure."
        };

        vec![Finding {
            severity,
            category: "Cgroup/Docker".to_string(),
            title,
            evidence: vec![format!(
                "Host CPU idle = {:.1}%, CPU Steal = {:.1}%",
                host_idle, snap.cpu.steal_pct
            )],
            culprits,
            action: action.to_string(),
        }]
    }
}
