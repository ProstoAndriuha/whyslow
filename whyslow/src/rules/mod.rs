pub mod cpu_runq;
pub mod cpu_steal;
pub mod cpu_throttle;
pub mod disk_io;
pub mod memory;
pub mod network;

use crate::model::{Finding, Severity, TelemetrySnapshot};

/// Extensible diagnostic rule trait.
/// Contributors can add a new rule by implementing this trait in `src/rules/`
/// and registering it in `RuleEngine::default_rules()`.
#[allow(dead_code)]
pub trait DiagnosticRule {
    fn id(&self) -> &'static str;
    fn evaluate(&self, snap: &TelemetrySnapshot) -> Vec<Finding>;
}

pub struct RuleEngine {
    rules: Vec<Box<dyn DiagnosticRule>>,
}

impl RuleEngine {
    pub fn default_rules() -> Self {
        Self {
            rules: vec![
                Box::new(cpu_steal::CpuStealRule),
                Box::new(cpu_throttle::CpuThrottleRule),
                Box::new(cpu_runq::CpuRunqRule),
                Box::new(disk_io::DiskIoRule),
                Box::new(memory::MemoryRule),
                Box::new(network::NetworkRule),
            ],
        }
    }

    pub fn diagnose(&self, snap: &TelemetrySnapshot) -> Vec<Finding> {
        let mut findings = Vec::new();
        for rule in &self.rules {
            findings.extend(rule.evaluate(snap));
        }
        // Sort Critical -> Warn -> Info -> Ok
        findings.sort_by_key(|a| std::cmp::Reverse(a.severity));
        findings
    }
}

pub fn max_severity(findings: &[Finding]) -> Severity {
    findings
        .iter()
        .map(|f| f.severity)
        .max()
        .unwrap_or(Severity::Ok)
}
