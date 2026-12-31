//! `codeforge scan`

use crate::local::{data_directory, keep};
use crate::rules::count;
use crate::server::UploadArgs;
use crate::{ConfigFile, Failure, Outcome, rules, style};
use anstream::{eprint, eprintln, println};
use clap::Args;
use codeforge_analyzer::{
    AnalyzeError, Auditor, DiagnosticKind, OSV_ENDPOINT, Options, Phase, REPORT_SCHEMA, Rating, Report, analyze_path,
};
use codeforge_core::{Confidence, Config, Domain, Finding, Language, Severity};
use codeforge_reporting::{Format, effort, render};
use std::io::{IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Mutex;
use std::time::{Duration, Instant};

#[derive(Args)]
pub struct ScanArgs {
    /// Directory or file to analyze
    #[arg(default_value = ".")]
    path: PathBuf,
    /// Apply security rules only
    #[arg(long)]
    security: bool,
    /// Analyze only this language; can be repeated
    #[arg(long, short, value_name = "LANGUAGE")]
    language: Vec<Language>,
    /// Format of the standard output: text, json, sarif, csv, markdown or html
    #[arg(long, short, default_value = "text")]
    format: String,
    /// Write a report file; the extension selects the format. Can be repeated
    #[arg(long, short, value_name = "FILE")]
    output: Vec<PathBuf>,
    #[command(flatten)]
    config: ConfigFile,
    /// JSON report to compare with
    #[arg(long, value_name = "FILE")]
    baseline: Option<PathBuf>,
    /// Severity that fails the quality gate, or `none` [default: from the configuration]
    #[arg(long, value_name = "SEVERITY")]
    fail_on: Option<String>,
    /// Lowest severity listed in the text output
    #[arg(long, default_value = "low", value_name = "SEVERITY")]
    min_severity: Severity,
    /// List suppressed findings as well
    #[arg(long)]
    show_suppressed: bool,
    /// Look up known vulnerabilities; sends package names and versions to osv.dev
    #[arg(long)]
    audit_dependencies: bool,
    /// Address of an OSV-compatible service
    #[arg(long, default_value = OSV_ENDPOINT, value_name = "URL", hide = true)]
    osv_url: String,
    /// Do not read or write cached results
    #[arg(long)]
    no_cache: bool,
    /// Do not keep the result for `report`, `history` and `dashboard`
    #[arg(long)]
    no_history: bool,
    #[command(flatten)]
    upload: UploadArgs,
    /// Worker threads [default: all cores]
    #[arg(long, value_name = "N")]
    threads: Option<usize>,
    /// Print neither progress nor findings, only the result
    #[arg(long, short)]
    quiet: bool,
}

pub fn run(args: ScanArgs) -> Outcome {
    let text_output = args.format == "text";
    let format = if text_output { None } else { Some(args.format.parse::<Format>().map_err(Failure::usage)?) };
    let outputs = args.output.iter().map(|path| {
        let format = Format::from_file_name(&path.to_string_lossy());
        format.map(|f| (path, f)).ok_or_else(|| {
            Failure::usage(format!(
                "{}: the extension does not name a report format (.json, .sarif, .csv, .md, .html)",
                path.display()
            ))
        })
    });
    let outputs = outputs.collect::<Result<Vec<_>, _>>()?;

    let mut config = args.config.load(&args.path)?;
    apply_overrides(&args, &mut config)?;
    let mut rules = rules::load(&config)?;
    if args.security {
        rules.restrict_to(Domain::Security);
    }
    let baseline = args.baseline.as_deref().map(read_report).transpose()?;
    let upload = args.upload.target(&args.path)?;
    let data = data_directory(&args.path);
    // Partial results would look like progress in the history.
    let partial = args.security || !args.language.is_empty() || args.path.is_file();
    if upload.is_some() && partial {
        return Err(Failure::usage("only complete scans can be uploaded; leave out --security and --language"));
    }
    let keeps = !args.no_history && !partial;
    let auditor = args.audit_dependencies.then(|| Auditor::new(&args.osv_url, Some(data.join("advisories"))));
    let progress = ProgressLine::new(!args.quiet && std::io::stderr().is_terminal());
    let show = |phase| progress.show(phase);
    let options = Options {
        cache: (!args.no_cache).then_some(data),
        baseline: baseline.as_ref(),
        auditor: auditor.as_ref(),
        keep_sources: keeps || args.upload.with_source,
        progress: Some(&show),
        ..Default::default()
    };
    let report = analyze_path(&args.path, &config, &rules, &options);
    progress.clear();
    let mut report = report.map_err(|e| match e {
        AnalyzeError::NotFound(_) | AnalyzeError::Config(_) => Failure::usage(e),
        _ => Failure::runtime(e),
    })?;

    let passed = match &upload {
        Some(upload) => {
            let sources = if args.upload.with_source { Vec::new() } else { std::mem::take(&mut report.sources) };
            let passed = upload.send(&report)?;
            report.sources.extend(sources);
            Some(passed)
        }
        _ => None,
    };
    let sources = std::mem::take(&mut report.sources);
    for (path, format) in &outputs {
        std::fs::write(path, render(&report, *format))
            .map_err(|e| Failure::runtime(format!("cannot write {}: {e}", path.display())))?;
    }
    match format {
        Some(format) => {
            // `println!` would add a second line break and panics when the reader has gone.
            let _ = std::io::stdout().write_all(render(&report, format).as_bytes());
        }
        None => {
            if !args.quiet {
                print_findings(&report, args.min_severity, args.show_suppressed);
            }
            print_summary(&report);
            outputs.iter().for_each(|(path, _)| println!("Report written to {}", path.display()));
        }
    }
    if keeps {
        let complete = Report { sources, ..report.clone() };
        match keep(&args.path, complete) {
            Ok(Some((new, fixed))) if text_output && report.comparison.is_none() => {
                println!("Since last scan  {new} new, {fixed} fixed");
            }
            Ok(_) => {}
            // The scan itself succeeded, for example in a directory that is read-only.
            Err(failure) => eprintln!("{}: the result was not kept: {}", style::yellow("warning"), failure.message),
        }
    }
    if report.analysis.files_failed > 0 {
        return Err(Failure::runtime(format!(
            "{} could not be analyzed; see the remarks above",
            count(report.analysis.files_failed as usize, "file")
        )));
    }
    if let Some(passed) = passed.filter(|passed| text_output && *passed != report.gate.passed) {
        let verdict = if passed { style::green("passed") } else { style::red("failed") };
        println!("With the reviews on the server, the quality gate {verdict}");
    }
    Ok(ExitCode::from(u8::from(!passed.unwrap_or(report.gate.passed))))
}

fn apply_overrides(args: &ScanArgs, config: &mut Config) -> Result<(), Failure> {
    if !args.language.is_empty() {
        config.analysis.languages = args.language.clone();
    }
    if let Some(threads) = args.threads {
        config.analysis.threads = threads;
    }
    match args.fail_on.as_deref() {
        Some("none") => config.gate.fail_on = None,
        Some(severity) => config.gate.fail_on = Some(severity.parse().map_err(Failure::usage)?),
        None => {}
    }
    Ok(())
}

pub fn read_report(path: &Path) -> Result<Report, Failure> {
    let text =
        std::fs::read_to_string(path).map_err(|e| Failure::usage(format!("cannot read {}: {e}", path.display())))?;
    let version = serde_json::from_str::<serde_json::Value>(&text).ok().and_then(|v| v["schema_version"].as_u64());
    if version != Some(u64::from(REPORT_SCHEMA)) {
        return Err(Failure::usage(format!(
            "{} is not a JSON report of a compatible CodeForge release",
            path.display()
        )));
    }
    serde_json::from_str(&text).map_err(|e| Failure::usage(format!("{} is not a valid report: {e}", path.display())))
}

/// One line on the terminal that is rewritten in place.
struct ProgressLine {
    enabled: bool,
    last: Mutex<Option<Instant>>,
}

impl ProgressLine {
    fn new(enabled: bool) -> Self {
        ProgressLine { enabled, last: Mutex::new(None) }
    }

    fn show(&self, phase: Phase) {
        if !self.enabled {
            return;
        }
        let Ok(mut last) = self.last.try_lock() else { return };
        let is_step = matches!(phase, Phase::Analyzing { done, total } if done > 0 && done < total);
        if is_step && last.is_some_and(|t| t.elapsed() < Duration::from_millis(80)) {
            return;
        }
        *last = Some(Instant::now());
        let text = match phase {
            Phase::Discovering => "Looking for source files".to_string(),
            Phase::Analyzing { done, total } => format!("Analyzing files {done}/{total}"),
            Phase::Connecting => "Connecting files, tracing data flow".to_string(),
            Phase::Auditing => "Looking up known vulnerabilities".to_string(),
            Phase::Finishing => "Preparing the report".to_string(),
        };
        eprint!("\r\x1b[2K{}", style::dim(&text));
        let _ = std::io::stderr().flush();
    }

    fn clear(&self) {
        if self.enabled {
            eprint!("\r\x1b[2K");
            let _ = std::io::stderr().flush();
        }
    }
}

fn print_findings(report: &Report, min_severity: Severity, show_suppressed: bool) {
    let shown = |f: &&Finding| f.severity >= min_severity && (show_suppressed || f.is_open());
    let mut path = "";
    for f in report.findings.iter().filter(shown) {
        if f.location.path != path {
            path = &f.location.path;
            println!("{}", style::bold(path));
        }
        let place = format!("{}:{}", f.location.start_line, f.location.start_column);
        let potential = if f.assessment == codeforge_core::Assessment::Potential {
            style::dim(" (potential)")
        } else {
            String::new()
        };
        println!("  {place:<9} {} {}{potential}  {}", style::severity(f.severity), f.title, style::dim(&f.rule_id));
        println!("            {}", f.message);
        // The last step repeats the reported line.
        for step in f.evidence.iter().take(f.evidence.len().saturating_sub(1)) {
            println!(
                "            {}",
                style::dim(&format!("{}:{}  {}", step.location.path, step.location.start_line, step.message))
            );
        }
        if let Some(suppression) = &f.suppression {
            println!("            {}", style::dim(&format!("suppressed: {}", suppression.reason)));
        }
    }
    if !path.is_empty() {
        println!();
    }
    let hidden = report.findings.iter().filter(|f| f.is_open() && f.severity < min_severity).count();
    if hidden > 0 {
        println!("{}\n", style::dim(&format!("{} below severity {min_severity} not listed", count(hidden, "finding"))));
    }
    for d in &report.diagnostics {
        let place = match d.line {
            Some(line) => format!("{}:{line}: ", d.path),
            None if d.path.is_empty() => String::new(),
            None => format!("{}: ", d.path),
        };
        let label = match d.kind {
            DiagnosticKind::Failure => style::red("error"),
            DiagnosticKind::Skipped => style::dim("skipped"),
            _ => style::yellow("warning"),
        };
        eprintln!("{label}: {place}{}", d.message);
    }
}

fn print_summary(report: &Report) {
    let s = &report.summary;
    let rating = |r: Option<Rating>| r.map_or("-".to_string(), |r| r.to_string());
    let cached = if report.analysis.files_cached > 0 {
        format!(", {} unchanged", report.analysis.files_cached)
    } else {
        String::new()
    };
    println!(
        "{}  {}{cached}, {} lines of code, {:.1} s",
        style::bold(&report.project.name),
        count(s.files as usize, "file"),
        s.code_lines,
        report.analysis.duration_ms as f64 / 1000.0
    );
    let severities: Vec<String> =
        s.by_severity.iter().rev().filter(|(_, n)| **n > 0).map(|(severity, n)| format!("{n} {severity}")).collect();
    let detail = if severities.is_empty() { String::new() } else { format!(" ({})", severities.join(", ")) };
    println!(
        "Findings         {}{detail}{}",
        s.findings,
        if s.suppressed > 0 { format!(", {} suppressed", s.suppressed) } else { String::new() }
    );
    println!("Security         {}", rating(report.ratings.security));
    println!("Reliability      {}", rating(report.ratings.reliability));
    println!("Maintainability  {}  {} technical debt", rating(report.ratings.maintainability), effort(s.debt_minutes));
    println!("Duplication      {} %", s.duplication_percent);
    if let Some(c) = &report.comparison {
        println!("Since baseline   {} new, {} fixed", c.new.len(), c.fixed.len());
    }
    println!("Quality gate     {}", if report.gate.passed { style::green("passed") } else { style::red("failed") });
    for c in report.gate.conditions.iter().filter(|c| !c.passed) {
        println!("                 {}: {} (limit {})", c.description, c.actual, c.limit);
    }
    let uncertain = report.findings.iter().filter(|f| f.is_open() && f.confidence == Confidence::Low).count();
    if uncertain > 0 {
        println!(
            "{}",
            style::dim(&format!("{} of low confidence do not count for ratings", count(uncertain, "finding")))
        );
    }
}
