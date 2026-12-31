use codeforge_analyzer::Report;

const COLUMNS: &[&str] = &[
    "rule_id",
    "title",
    "severity",
    "confidence",
    "assessment",
    "domain",
    "category",
    "cwe",
    "path",
    "start_line",
    "start_column",
    "end_line",
    "end_column",
    "message",
    "remediation",
    "effort_minutes",
    "suppressed",
    "suppression_reason",
    "fingerprint",
];

pub fn render(report: &Report) -> String {
    let mut out = COLUMNS.join(",") + "\r\n";
    for f in &report.findings {
        let l = &f.location;
        let numbers = [l.start_line, l.start_column, l.end_line, l.end_column].map(|n| n.to_string());
        let effort = f.effort_minutes.to_string();
        let row: [&str; COLUMNS.len()] = [
            &f.rule_id,
            &f.title,
            f.severity.id(),
            f.confidence.id(),
            f.assessment.id(),
            f.domain.id(),
            f.category.id(),
            f.cwe.as_deref().unwrap_or(""),
            &l.path,
            &numbers[0],
            &numbers[1],
            &numbers[2],
            &numbers[3],
            &f.message,
            &f.remediation,
            &effort,
            if f.is_open() { "false" } else { "true" },
            f.suppression.as_ref().map_or("", |s| &s.reason),
            &f.fingerprint,
        ];
        out.push_str(&row.map(field).join(","));
        out.push_str("\r\n");
    }
    out
}

/// RFC 4180 quoting. Spreadsheets execute cells that start like a formula, and paths and
/// messages contain text from the analysed code, so those cells get a leading apostrophe.
fn field(text: &str) -> String {
    let guarded =
        if text.starts_with(['=', '+', '-', '@', '\t', '\r']) { format!("'{text}") } else { text.to_string() };
    if guarded.contains([',', '"', '\n', '\r']) { format!("\"{}\"", guarded.replace('"', "\"\"")) } else { guarded }
}
