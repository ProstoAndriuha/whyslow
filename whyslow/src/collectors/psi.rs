use std::fs;

use crate::model::{PsiMetrics, PsiResource};

#[derive(Debug, Default, Clone)]
pub struct PsiRawResource {
    pub some_avg10: f64,
    pub some_avg60: f64,
    pub some_total_us: u64,
    pub full_avg10: f64,
    pub full_avg60: f64,
    pub full_total_us: u64,
}

#[derive(Debug, Default, Clone)]
pub struct PsiRaw {
    pub available: bool,
    pub cpu: PsiRawResource,
    pub memory: PsiRawResource,
    pub io: PsiRawResource,
}

pub fn read_psi_raw() -> PsiRaw {
    let cpu = fs::read_to_string("/proc/pressure/cpu").ok();
    let mem = fs::read_to_string("/proc/pressure/memory").ok();
    let io = fs::read_to_string("/proc/pressure/io").ok();
    let available = cpu.is_some() || mem.is_some() || io.is_some();

    PsiRaw {
        available,
        cpu: cpu.as_deref().map(parse_psi_file).unwrap_or_default(),
        memory: mem.as_deref().map(parse_psi_file).unwrap_or_default(),
        io: io.as_deref().map(parse_psi_file).unwrap_or_default(),
    }
}

pub fn parse_psi_file(content: &str) -> PsiRawResource {
    let mut res = PsiRawResource::default();
    for line in content.lines() {
        let mut parts = line.split_whitespace();
        let kind = match parts.next() {
            Some(k) => k,
            None => continue,
        };
        let mut avg10 = 0.0;
        let mut avg60 = 0.0;
        let mut total = 0u64;
        for token in parts {
            if let Some(v) = token.strip_prefix("avg10=") {
                avg10 = v.parse().unwrap_or(0.0);
            } else if let Some(v) = token.strip_prefix("avg60=") {
                avg60 = v.parse().unwrap_or(0.0);
            } else if let Some(v) = token.strip_prefix("total=") {
                total = v.parse().unwrap_or(0);
            }
        }
        match kind {
            "some" => {
                res.some_avg10 = avg10;
                res.some_avg60 = avg60;
                res.some_total_us = total;
            }
            "full" => {
                res.full_avg10 = avg10;
                res.full_avg60 = avg60;
                res.full_total_us = total;
            }
            _ => {}
        }
    }
    res
}

pub fn compute_psi(before: &PsiRaw, after: &PsiRaw, elapsed_secs: f64) -> PsiMetrics {
    let window_us = (elapsed_secs * 1_000_000.0).max(1.0);
    PsiMetrics {
        available: before.available || after.available,
        cpu: delta_resource(&before.cpu, &after.cpu, window_us),
        memory: delta_resource(&before.memory, &after.memory, window_us),
        io: delta_resource(&before.io, &after.io, window_us),
    }
}

fn delta_resource(b: &PsiRawResource, a: &PsiRawResource, window_us: f64) -> PsiResource {
    let d_some = a.some_total_us.saturating_sub(b.some_total_us) as f64;
    let d_full = a.full_total_us.saturating_sub(b.full_total_us) as f64;
    PsiResource {
        some_avg10: a.some_avg10,
        some_avg60: a.some_avg60,
        full_avg10: a.full_avg10,
        full_avg60: a.full_avg60,
        window_some_pct: ((d_some / window_us) * 100.0).min(100.0),
        window_full_pct: ((d_full / window_us) * 100.0).min(100.0),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_psi() {
        let sample = "some avg10=12.50 avg60=4.20 avg300=1.00 total=1500000\nfull avg10=3.10 avg60=1.00 avg300=0.50 total=400000\n";
        let r = parse_psi_file(sample);
        assert!((r.some_avg10 - 12.5).abs() < 1e-6);
        assert_eq!(r.some_total_us, 1_500_000);
        assert_eq!(r.full_total_us, 400_000);
    }
}
