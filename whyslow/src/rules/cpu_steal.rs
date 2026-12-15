use crate::model::{Finding, Severity, TelemetrySnapshot};
use crate::rules::DiagnosticRule;

pub struct CpuStealRule;

impl DiagnosticRule for CpuStealRule {
    fn id(&self) -> &'static str {
        "cpu_steal"
    }

    fn evaluate(&self, snap: &TelemetrySnapshot) -> Vec<Finding> {
        let steal = snap.cpu.steal_pct;
        if steal >= 15.0 {
            vec![Finding {
                severity: Severity::Critical,
                category: "Hypervisor".to_string(),
                title: "Severe CPU Steal (noisy neighbor on VPS host)".to_string(),
                evidence: vec![format!(
                    "CPU steal = {:.1}% (host hypervisor is preempting your vCPUs)",
                    steal
                )],
                culprits: vec!["Underlying hypervisor / shared physical host".to_string()],
                action: "Your code is not the primary bottleneck. Open a ticket with your VPS provider, migrate to another node, or upgrade to dedicated vCPU.".to_string(),
            }]
        } else if steal >= 5.0 {
            vec![Finding {
                severity: Severity::Warn,
                category: "Hypervisor".to_string(),
                title: "Elevated CPU Steal on VPS host".to_string(),
                evidence: vec![format!(
                    "CPU steal = {:.1}% during sampling window",
                    steal
                )],
                culprits: vec!["Shared VPS hypervisor contention".to_string()],
                action: "Monitor steal over time; if latency spikes correlate with steal > 5%, consider moving to a less oversubscribed VPS node.".to_string(),
            }]
        } else {
            vec![Finding {
                severity: Severity::Ok,
                category: "Hypervisor".to_string(),
                title: format!("CPU Steal {:.1}% (no noisy neighbor detected)", steal),
                evidence: vec![],
                culprits: vec![],
                action: String::new(),
            }]
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_noisy_neighbor() {
        let mut snap = TelemetrySnapshot::default();
        snap.cpu.steal_pct = 22.4;
        let res = CpuStealRule.evaluate(&snap);
        assert_eq!(res[0].severity, Severity::Critical);
    }
}
