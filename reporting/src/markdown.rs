//! Summary for pull requests, chat and job pages.

use crate::effort;
use codeforge_analyzer::{Rating, Report};
use codeforge_core::{Finding, Severity};
use std::fmt::Write;

const MAX_FINDINGS: usize = 50;

pub fn render(report: &Report) -> String {
    let mut out = String::new();
    write(report, &mut out).expect("writing to a string cannot fail");
    out
}

fn write(report: &Report, out: &mut String) -> std::fmt::Result {
    let s = &report.summary;
    let rating = |r: Option<Rating>| r.map_or("not checked".to_string(), |r| r.to_string());
    writeln!(out, "# CodeForge report: {}\n", text(&report.project.name))?;
    writeln!(out, "**Quality gate: {}**\n", if report.gate.passed { "passed" } else { "failed" })?;
    for condition in report.gate.conditions.iter().filter(|c| !c.passed) {
        writeln!(out, "- {}: {} (limit {})", condition.description, condition.actual, condition.limit)?;
    }
    if !report.gate.passed {
        writeln!(out)?;
    }
    writeln!(
        out,
        "| Security | Reliability | Maintainability | Duplication | Technical debt |\n| --- | --- | --- | --- | --- |"
    )?;
    writeln!(
        out,
        "| {} | {} | {} | {} % | {} |\n",
        rating(report.ratings.security),
        rating(report.ratings.reliability),
        rating(report.ratings.maintainability),
        s.duplication_percent,
        effort(s.debt_minutes)
    )?;
    writeln!(out, "| Severity | Findings |\n| --- | ---: |")?;
    for (severity, count) in s.by_severity.iter().rev() {
        writeln!(out, "| {severity} | {count} |")?;
    }
    writeln!(out, "| **total** | **{}** |\n", s.findings)?;
    if s.suppressed > 0 {
        writeln!(out, "{} more findings are suppressed with a documented reason.\n", s.suppressed)?;
    }
    if let Some(c) = &report.comparison {
        writeln!(
            out,
            "Compared with the analysis of {}: {} new, {} fixed, {} unchanged.\n",
            c.baseline,
            c.new.len(),
            c.fixed.len(),
            c.unchanged
        )?;
    }

    let mut open: Vec<&Finding> =
        report.findings.iter().filter(|f| f.is_open() && f.severity > Severity::Info).collect();
    // The sort is stable: findings of equal severity stay in file order.
    open.sort_by_key(|f| (std::cmp::Reverse(f.severity), std::cmp::Reverse(f.confidence)));
    if !open.is_empty() {
        writeln!(out, "## Findings\n\n| Severity | Rule | Location | Description |\n| --- | --- | --- | --- |")?;
        for f in open.iter().take(MAX_FINDINGS) {
            let place = format!("{}:{}", f.location.path, f.location.start_line);
            writeln!(out, "| {} | {} | {} | {} |", f.severity, f.rule_id, code(&place), text(&f.message))?;
        }
        writeln!(out)?;
        if open.len() > MAX_FINDINGS {
            writeln!(out, "{} more findings are in the complete report.\n", open.len() - MAX_FINDINGS)?;
        }
    }

    writeln!(out, "## Project\n")?;
    writeln!(out, "- {} files, {} lines of code, {} functions", s.files, s.code_lines, s.functions)?;
    for l in &report.project.languages {
        writeln!(out, "- {}: {} files, {} lines of code", l.language.display_name(), l.files, l.code_lines)?;
    }
    writeln!(
        out,
        "- Cyclomatic complexity: {} on average, {} at most",
        s.complexity.cyclomatic_average, s.complexity.cyclomatic_max
    )?;
    writeln!(
        out,
        "- Modules: {}, dependencies between them: {}, cycles: {}",
        report.dependency_graph.nodes.len(),
        report.dependency_graph.edges.len(),
        report.dependency_graph.cycles.len()
    )?;
    let audited = if report.analysis.dependencies_audited {
        "checked for known vulnerabilities"
    } else {
        "not checked for known vulnerabilities"
    };
    writeln!(out, "- Declared third-party packages: {} ({audited})", report.dependencies.len())?;
    writeln!(
        out,
        "- Analyzed {} in {} ms with CodeForge {}",
        report.analysis.started_at, report.analysis.duration_ms, report.tool.version
    )?;
    if !report.diagnostics.is_empty() {
        writeln!(
            out,
            "- {} remarks about the completeness of this analysis are in the complete report",
            report.diagnostics.len()
        )?;
    }
    Ok(())
}

/// Messages quote code in backticks; everything else must not become markup.
fn text(value: &str) -> String {
    let mut out = String::new();
    for (i, part) in value.split('`').enumerate() {
        if i > 0 {
            out.push('`');
        }
        for c in part.chars() {
            match c {
                '\n' | '\r' => out.push(' '),
                '|' => out.push_str("\\|"),
                '<' if i % 2 == 0 => out.push_str("&lt;"),
                '*' | '_' | '[' | ']' if i % 2 == 0 => {
                    out.push('\\');
                    out.push(c);
                }
                _ => out.push(c),
            }
        }
    }
    out
}

fn code(value: &str) -> String {
    format!("`{}`", value.replace('`', "'").replace('|', "\\|"))
}
