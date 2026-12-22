use std::path::PathBuf;
use std::time::Duration;

use clap::{Parser, ValueEnum};

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum FailOn {
    None,
    Warn,
    Critical,
}

#[derive(Debug, Parser)]
#[command(
    name = "whyslow",
    version,
    about = "One-shot eBPF & Linux kernel performance doctor — find why your VPS or server is slow in 10 seconds",
    long_about = "whyslow samples kernel eBPF tracepoints (CPU runqueue, block I/O, TCP retransmits, DNS) \
and Linux telemetry (/proc, PSI, cgroup v2, Docker, conntrack) over a short window and produces a ranked root-cause diagnosis."
)]
pub struct Cli {
    /// Sampling window duration (e.g. 5s, 10s, 30s, 1m, or plain seconds)
    #[arg(short = 'd', long = "duration", default_value = "10s", value_parser = parse_duration)]
    pub duration: Duration,

    /// Output diagnosis and raw telemetry as JSON to stdout
    #[arg(long = "json", conflicts_with = "markdown")]
    pub json: bool,

    /// Output diagnosis as paste-ready Markdown (ideal for GitHub issues, Slack, or LLMs)
    #[arg(long = "md", alias = "markdown", conflicts_with = "json")]
    pub markdown: bool,

    /// Also write a self-contained single-file HTML report to this path
    #[arg(long = "html", value_name = "PATH")]
    pub html: Option<PathBuf>,

    /// Disable eBPF probes and use only /proc, PSI, and cgroup telemetry
    #[arg(long = "no-ebpf")]
    pub no_ebpf: bool,

    /// Maximum number of top offending processes/containers to display per finding
    #[arg(long = "top", default_value_t = 5)]
    pub top: usize,

    /// Disable ANSI colors in terminal output
    #[arg(long = "no-color")]
    pub no_color: bool,

    /// Show non-empty latency histograms in the terminal report
    #[arg(long)]
    pub hist: bool,

    /// Exit with non-zero status code if findings reach this severity (useful in CI / alerts)
    #[arg(long = "fail-on", value_enum, default_value_t = FailOn::None)]
    pub fail_on: FailOn,
}

pub fn parse_duration(input: &str) -> Result<Duration, String> {
    let s = input.trim().to_ascii_lowercase();
    if s.is_empty() {
        return Err("duration cannot be empty".to_string());
    }
    let secs = if let Some(num) = s.strip_suffix("ms") {
        let ms: u64 = num
            .parse()
            .map_err(|_| format!("invalid millisecond duration: '{input}'"))?;
        if ms < 500 {
            return Err("minimum duration is 500ms".to_string());
        }
        return Ok(Duration::from_millis(ms));
    } else if let Some(num) = s.strip_suffix('s') {
        num.parse::<u64>()
            .map_err(|_| format!("invalid seconds duration: '{input}'"))?
    } else if let Some(num) = s.strip_suffix('m') {
        num.parse::<u64>()
            .map_err(|_| format!("invalid minutes duration: '{input}'"))?
            .saturating_mul(60)
    } else {
        s.parse::<u64>()
            .map_err(|_| format!("invalid duration '{input}': use e.g. 10s, 30s, 1m"))?
    };

    if secs == 0 {
        return Err("duration must be at least 1s".to_string());
    }
    if secs > 3600 {
        return Err("duration cannot exceed 3600s (1h)".to_string());
    }
    Ok(Duration::from_secs(secs))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn histograms_are_opt_in() {
        assert!(!Cli::try_parse_from(["whyslow"]).unwrap().hist);
        let cli = Cli::try_parse_from(["whyslow", "--hist", "--no-color"]).unwrap();
        assert!(cli.hist && cli.no_color);
    }

    #[test]
    fn parses_durations() {
        assert_eq!(parse_duration("10s").unwrap(), Duration::from_secs(10));
        assert_eq!(parse_duration("15").unwrap(), Duration::from_secs(15));
        assert_eq!(parse_duration("2m").unwrap(), Duration::from_secs(120));
        assert_eq!(parse_duration("500ms").unwrap(), Duration::from_millis(500));
        assert!(parse_duration("0s").is_err());
        assert!(parse_duration("abc").is_err());
    }
}
