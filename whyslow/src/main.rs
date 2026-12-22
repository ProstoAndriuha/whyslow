mod collectors;
mod config;
mod model;
mod report;
mod rules;

use std::fs;
use std::io::{self, Write};
use std::process::ExitCode;

use clap::Parser;

use crate::config::{Cli, FailOn};
use crate::model::{DiagnosisReport, Severity};
use crate::rules::{max_severity, RuleEngine};

fn main() -> ExitCode {
    let cli = Cli::parse();

    if !cli.json && !cli.markdown {
        eprint!(
            "Sampling Linux kernel & telemetry for {:.1}s...",
            cli.duration.as_secs_f64()
        );
        let _ = io::stderr().flush();
    }

    let snapshot = collectors::collect_snapshot(cli.duration, !cli.no_ebpf, cli.top);

    if !cli.json && !cli.markdown {
        eprintln!(" done.");
    }

    let engine = RuleEngine::default_rules();
    let findings = engine.diagnose(&snapshot);
    let worst = max_severity(&findings);
    let diagnosis = DiagnosisReport { snapshot, findings };

    if let Some(html_path) = &cli.html {
        let html = report::html::render_html(&diagnosis);
        if let Err(e) = fs::write(html_path, html) {
            eprintln!(
                "Failed to write HTML report to {}: {e}",
                html_path.display()
            );
            return ExitCode::from(2);
        }
        if !cli.json && !cli.markdown {
            eprintln!(
                "Wrote self-contained HTML report to {}",
                html_path.display()
            );
        }
    }

    if cli.json {
        match serde_json::to_string_pretty(&diagnosis) {
            Ok(s) => println!("{s}"),
            Err(e) => {
                eprintln!("Failed to serialize JSON: {e}");
                return ExitCode::from(2);
            }
        }
    } else if cli.markdown {
        print!("{}", report::markdown::render_markdown(&diagnosis));
    } else {
        print!(
            "{}",
            report::terminal::render_terminal(&diagnosis, cli.no_color, cli.hist)
        );
    }

    let should_fail = match cli.fail_on {
        FailOn::None => false,
        FailOn::Warn => worst >= Severity::Warn,
        FailOn::Critical => worst >= Severity::Critical,
    };

    if should_fail {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    }
}
