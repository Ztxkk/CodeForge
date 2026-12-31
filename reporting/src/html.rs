//! Self-contained page: no external resources, readable without scripts, light and dark.

use crate::effort;
use codeforge_analyzer::{Rating, Report};
use codeforge_core::{Assessment, Finding, Severity};
use std::fmt::Write;

/// Browsers become sluggish with more. The JSON report always has everything.
const MAX_FINDINGS: usize = 3000;
const MAX_ROWS: usize = 20;

pub fn render(report: &Report) -> String {
    let mut out = String::with_capacity(64 * 1024);
    write(report, &mut out).expect("writing to a string cannot fail");
    out
}

fn write(report: &Report, out: &mut String) -> std::fmt::Result {
    let name = text(&report.project.name);
    write!(
        out,
        "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n\
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n\
         <meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'; \
         script-src 'unsafe-inline'; base-uri 'none'; form-action 'none'\">\n\
         <title>CodeForge report: {name}</title>\n<style>\n{}</style>\n</head>\n<body>\n",
        include_str!("html/report.css")
    )?;
    header(report, out)?;
    writeln!(out, "<main>")?;
    findings(report, out)?;
    comparison(report, out)?;
    project(report, out)?;
    complexity(report, out)?;
    dependencies(report, out)?;
    remarks(report, out)?;
    write!(
        out,
        "</main>\n<footer>Created by CodeForge {} with the rule packs {}.</footer>\n<script>\n{}</script>\n</body>\n</html>\n",
        text(&report.tool.version),
        text(&report.tool.rule_packs.join(", ")),
        include_str!("html/report.js")
    )
}

fn header(report: &Report, out: &mut String) -> std::fmt::Result {
    let (s, gate) = (&report.summary, &report.gate);
    let (class, verdict) = if gate.passed { ("passed", "passed") } else { ("failed", "failed") };
    writeln!(
        out,
        "<header><div>\n<h1>{}</h1>\n<p class=\"muted\">Analyzed {} in {:.1} s</p>\n<p class=\"gate {class}\">Quality gate {verdict}</p>",
        text(&report.project.name),
        text(&report.analysis.started_at.replace('T', " ").replace('Z', " UTC")),
        report.analysis.duration_ms as f64 / 1000.0
    )?;
    if !gate.passed {
        writeln!(out, "<ul class=\"reasons\">")?;
        for c in gate.conditions.iter().filter(|c| !c.passed) {
            writeln!(out, "<li>{}: {} (limit {})</li>", text(&c.description), c.actual, c.limit)?;
        }
        writeln!(out, "</ul>")?;
    }
    let rating = |r: Option<Rating>| r.map_or("not checked".to_string(), |r| r.to_string());
    let cells = [
        ("Security", rating(report.ratings.security)),
        ("Reliability", rating(report.ratings.reliability)),
        ("Maintainability", rating(report.ratings.maintainability)),
        ("Technical debt", effort(s.debt_minutes)),
        ("Duplication", format!("{} %", s.duplication_percent)),
        ("Lines of code", thousands(s.code_lines)),
    ];
    write!(out, "<div class=\"ratings\">")?;
    for (label, value) in cells {
        write!(out, "<dl><div><dt>{label}</dt><dd>{value}</dd></div></dl>")?;
    }
    writeln!(out, "</div>\n</div></header>")
}

fn findings(report: &Report, out: &mut String) -> std::fmt::Result {
    let mut open: Vec<&Finding> = report.findings.iter().filter(|f| f.is_open()).collect();
    // Stable: findings of equal severity stay in file order.
    open.sort_by_key(|f| (std::cmp::Reverse(f.severity), std::cmp::Reverse(f.confidence)));
    writeln!(out, "<h2>Findings</h2>")?;
    if open.is_empty() {
        writeln!(out, "<p>No open findings.</p>")?;
    } else {
        let counts: Vec<(Severity, u32)> =
            report.summary.by_severity.iter().rev().map(|(s, n)| (*s, *n)).filter(|(_, n)| *n > 0).collect();
        write!(out, "<div class=\"split\" aria-hidden=\"true\">")?;
        for (severity, count) in &counts {
            write!(out, "<span class=\"{severity}\" style=\"flex:{count}\"></span>")?;
        }
        writeln!(out, "</div>\n<div class=\"filters\" hidden>")?;
        for (severity, count) in &counts {
            writeln!(
                out,
                "<label><input type=\"checkbox\" name=\"severity\" value=\"{severity}\" checked>\
                 <span class=\"level {severity}\">{count} {severity}</span></label>"
            )?;
        }
        writeln!(
            out,
            "<label>Search <input type=\"search\" placeholder=\"Title, rule or path\"></label>\
             <span id=\"shown\" class=\"muted\" role=\"status\"></span></div>"
        )?;
        for finding in open.iter().take(MAX_FINDINGS) {
            entry(finding, out)?;
        }
        if open.len() > MAX_FINDINGS {
            writeln!(
                out,
                "<p>{} less severe findings are not listed. The JSON report contains all of them.</p>",
                open.len() - MAX_FINDINGS
            )?;
        }
    }
    let suppressed: Vec<&Finding> = report.findings.iter().filter(|f| !f.is_open()).collect();
    if !suppressed.is_empty() {
        writeln!(out, "<h2>Suppressed findings</h2>")?;
        let rows = suppressed.iter().take(MAX_FINDINGS).map(|f| {
            let reason = f.suppression.as_ref().map_or("", |s| &s.reason);
            vec![text(&f.title), place(f), text(reason)]
        });
        table(out, &["Finding", "Location", "Reason"], rows)?;
    }
    Ok(())
}

fn place(f: &Finding) -> String {
    format!("<code>{}:{}</code>", text(&f.location.path), f.location.start_line)
}

fn entry(f: &Finding, out: &mut String) -> std::fmt::Result {
    writeln!(
        out,
        "<details class=\"finding\" data-severity=\"{0}\"><summary><span class=\"level {0}\">{0}</span>\
         <span class=\"title\">{1} <span class=\"muted\">{2}</span></span><span class=\"place\">{3}</span></summary>\
         <div class=\"body\">\n<p>{4}</p>",
        f.severity,
        text(&f.title),
        text(&f.rule_id),
        place(f),
        message(&f.message)
    )?;
    write!(out, "<div class=\"code\">")?;
    for (i, line) in f.snippet.lines.iter().enumerate() {
        let number = f.snippet.start_line + i as u32;
        let hit = (f.location.start_line..=f.location.end_line).contains(&number);
        write!(
            out,
            "<div{}><code class=\"n\">{number}</code><code class=\"t\">{}</code></div>",
            if hit { " class=\"hit\"" } else { "" },
            text(line)
        )?;
    }
    writeln!(out, "</div>")?;
    if !f.evidence.is_empty() {
        writeln!(out, "<ol class=\"trace\">")?;
        for step in &f.evidence {
            writeln!(
                out,
                "<li>{} <span class=\"muted\">{}:{}</span><code>{}</code></li>",
                message(&step.message),
                text(&step.location.path),
                step.location.start_line,
                text(&step.code)
            )?;
        }
        writeln!(out, "</ol>")?;
    }
    writeln!(out, "<p><strong>How to fix it.</strong> {}</p>", message(&f.remediation))?;
    let certainty = match f.assessment {
        Assessment::Confirmed => "Confirmed by the analysis",
        Assessment::Potential => "Potential: check whether it applies here",
    };
    let cwe = f.cwe.as_ref().map(|c| format!(", {}", text(c))).unwrap_or_default();
    writeln!(
        out,
        "<p class=\"muted\">{certainty}, {} confidence, {}{cwe}, about {} to fix</p>\n</div></details>",
        f.confidence,
        text(f.category.id()),
        effort(f.effort_minutes)
    )
}

fn comparison(report: &Report, out: &mut String) -> std::fmt::Result {
    let Some(c) = &report.comparison else { return Ok(()) };
    writeln!(
        out,
        "<h2>Changes</h2>\n<p>Compared with the analysis of {}: {} new, {} fixed and {} unchanged findings. \
         Lines of code {:+}, technical debt {:+} min, duplication {:+} percentage points.</p>",
        text(&c.baseline),
        c.new.len(),
        c.fixed.len(),
        c.unchanged,
        c.code_lines_change,
        c.debt_minutes_change,
        c.duplication_percent_change
    )?;
    if c.fixed.is_empty() {
        return Ok(());
    }
    let rows = c.fixed.iter().take(MAX_FINDINGS).map(|f| vec![text(&f.title), place(f)]);
    table(out, &["Fixed finding", "Former location"], rows)
}

fn project(report: &Report, out: &mut String) -> std::fmt::Result {
    let s = &report.summary;
    writeln!(
        out,
        "<h2>Project</h2>\n<p>{} files, {} functions, {} lines including {} lines of comments.</p>",
        s.files, s.functions, s.lines, s.comment_lines
    )?;
    let rows = report
        .project
        .languages
        .iter()
        .map(|l| vec![text(l.language.display_name()), thousands(l.files), thousands(l.code_lines)]);
    table(out, &["Language", "#Files", "#Lines of code"], rows)
}

fn complexity(report: &Report, out: &mut String) -> std::fmt::Result {
    if report.complex_functions.is_empty() {
        return Ok(());
    }
    let c = &report.summary.complexity;
    writeln!(
        out,
        "<h2>Complexity</h2>\n<p>Cyclomatic complexity is {} on average and {} at most.</p>",
        c.cyclomatic_average, c.cyclomatic_max
    )?;
    let rows = report.complex_functions.iter().take(MAX_ROWS).map(|f| {
        vec![
            format!("<code>{}</code>", text(&f.name)),
            format!("<code>{}:{}</code>", text(&f.path), f.line),
            f.cyclomatic.to_string(),
            f.cognitive.to_string(),
            f.lines.to_string(),
        ]
    });
    table(out, &["Function", "Location", "#Cyclomatic", "#Cognitive", "#Lines"], rows)
}

fn dependencies(report: &Report, out: &mut String) -> std::fmt::Result {
    let graph = &report.dependency_graph;
    writeln!(
        out,
        "<h2>Dependencies</h2>\n<p>{} modules with {} dependencies between them and {} circles.</p>",
        graph.nodes.len(),
        graph.edges.len(),
        graph.cycles.len()
    )?;
    if !graph.cycles.is_empty() {
        let rows = graph.cycles.iter().take(MAX_ROWS).map(|cycle| {
            let mut names: Vec<String> = cycle.iter().map(|m| format!("<code>{}</code>", text(m))).collect();
            names.extend(names.first().cloned());
            vec![names.join(" depends on ")]
        });
        table(out, &["Circular dependency"], rows)?;
    }
    let audited = if report.analysis.dependencies_audited {
        "They were checked for known vulnerabilities."
    } else {
        "They were not checked for known vulnerabilities."
    };
    writeln!(out, "<p>{} third-party packages are declared. {audited}</p>", report.dependencies.len())
}

fn remarks(report: &Report, out: &mut String) -> std::fmt::Result {
    if report.diagnostics.is_empty() {
        return Ok(());
    }
    writeln!(out, "<h2>Limits of this analysis</h2>")?;
    let rows = report.diagnostics.iter().take(200).map(|d| {
        let line = d.line.map(|l| format!(":{l}")).unwrap_or_default();
        vec![format!("<code>{}{line}</code>", text(&d.path)), text(&d.message)]
    });
    table(out, &["File", "Remark"], rows)?;
    if report.diagnostics.len() > 200 {
        writeln!(out, "<p>{} more remarks are in the JSON report.</p>", report.diagnostics.len() - 200)?;
    }
    Ok(())
}

/// Cells are HTML. A heading that starts with `#` belongs to a column of numbers.
fn table(out: &mut String, headings: &[&str], rows: impl Iterator<Item = Vec<String>>) -> std::fmt::Result {
    let class = |i: usize| if headings[i].starts_with('#') { " class=\"num\"" } else { "" };
    write!(out, "<div class=\"scroll\"><table><thead><tr>")?;
    for (i, heading) in headings.iter().enumerate() {
        write!(out, "<th{}>{}</th>", class(i), heading.trim_start_matches('#'))?;
    }
    writeln!(out, "</tr></thead><tbody>")?;
    for row in rows {
        write!(out, "<tr>")?;
        for (i, cell) in row.iter().enumerate() {
            write!(out, "<td{}>{cell}</td>", class(i))?;
        }
        writeln!(out, "</tr>")?;
    }
    writeln!(out, "</tbody></table></div>")
}

/// `1234567` becomes `1,234,567`.
fn thousands(value: u32) -> String {
    let digits = value.to_string();
    let mut out = String::new();
    for (i, digit) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(digit);
    }
    out
}

fn text(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for c in value.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            // Bidirectional controls can make code look different from what it is.
            '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' => write!(out, "[U+{:04X}]", c as u32).expect("string"),
            _ => out.push(c),
        }
    }
    out
}

/// Messages quote code in backticks.
fn message(value: &str) -> String {
    let parts: Vec<&str> = value.split('`').collect();
    let mut out = String::new();
    for (i, part) in parts.iter().enumerate() {
        match i % 2 {
            1 if i + 1 < parts.len() => write!(out, "<code>{}</code>", text(part)).expect("string"),
            1 => write!(out, "`{}", text(part)).expect("string"),
            _ => out.push_str(&text(part)),
        }
    }
    out
}
