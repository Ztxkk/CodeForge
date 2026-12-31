//! SARIF 2.1.0, as read by GitHub code scanning and most editors.

use codeforge_analyzer::{DiagnosticKind, Report};
use codeforge_core::{Finding, Location, Severity};
use serde_json::{Value, json};
use std::collections::BTreeMap;

pub fn render(report: &Report) -> String {
    let mut rules: BTreeMap<&str, &Finding> = BTreeMap::new();
    for finding in &report.findings {
        rules.entry(&finding.rule_id).or_insert(finding);
    }
    let index: BTreeMap<&str, usize> = rules.keys().enumerate().map(|(i, id)| (*id, i)).collect();
    let descriptors: Vec<Value> = rules.iter().map(|(id, example)| descriptor(id, example)).collect();
    let results: Vec<Value> = report.findings.iter().map(|f| result(f, index[f.rule_id.as_str()], report)).collect();
    let notifications: Vec<Value> = report
        .diagnostics
        .iter()
        .map(|d| {
            let level = match d.kind {
                DiagnosticKind::Failure => "error",
                DiagnosticKind::Skipped => "note",
                _ => "warning",
            };
            let mut notification = json!({"level": level, "message": {"text": d.message}});
            if !d.path.is_empty() {
                let mut physical = json!({"artifactLocation": artifact(&d.path)});
                if let Some(line) = d.line {
                    physical["region"] = json!({"startLine": line});
                }
                notification["locations"] = json!([{"physicalLocation": physical}]);
            }
            notification
        })
        .collect();
    let log = json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": report.tool.name,
                "semanticVersion": report.tool.version,
                "rules": descriptors,
            }},
            "columnKind": "unicodeCodePoints",
            "invocations": [{
                "executionSuccessful": report.analysis.files_failed == 0,
                "startTimeUtc": report.analysis.started_at,
                "toolExecutionNotifications": notifications,
            }],
            "results": results,
        }]
    });
    serde_json::to_string_pretty(&log).expect("JSON values are serializable") + "\n"
}

fn descriptor(id: &str, example: &Finding) -> Value {
    let mut tags = vec![example.domain.id().to_string(), example.category.id().to_string()];
    if let Some(cwe) = &example.cwe {
        tags.push(format!("external/cwe/{}", cwe.to_lowercase()));
    }
    let mut properties = json!({"tags": tags, "precision": example.confidence.id()});
    if example.domain == codeforge_core::Domain::Security {
        // GitHub derives its severity from this number.
        let score = match example.severity {
            Severity::Critical => "9.5",
            Severity::High => "8.0",
            Severity::Medium => "5.5",
            Severity::Low => "3.0",
            Severity::Info => "1.0",
        };
        properties["security-severity"] = json!(score);
    }
    json!({
        "id": id,
        "name": example.title,
        "shortDescription": {"text": example.title},
        "help": {"text": example.remediation},
        "defaultConfiguration": {"level": level(example.severity)},
        "properties": properties,
    })
}

fn level(severity: Severity) -> &'static str {
    match severity {
        Severity::Critical | Severity::High => "error",
        Severity::Medium => "warning",
        Severity::Low | Severity::Info => "note",
    }
}

fn result(finding: &Finding, rule_index: usize, report: &Report) -> Value {
    let mut result = json!({
        "ruleId": finding.rule_id,
        "ruleIndex": rule_index,
        "level": level(finding.severity),
        "message": {"text": finding.message},
        "locations": [{"physicalLocation": physical(&finding.location)}],
        "partialFingerprints": {"codeforge/v1": finding.fingerprint},
        "properties": {
            "severity": finding.severity.id(),
            "confidence": finding.confidence.id(),
            "assessment": finding.assessment.id(),
        },
    });
    if finding.evidence.len() > 1 {
        let steps: Vec<Value> = finding
            .evidence
            .iter()
            .map(|e| json!({"location": {"physicalLocation": physical(&e.location), "message": {"text": e.message}}}))
            .collect();
        result["codeFlows"] = json!([{"threadFlows": [{"locations": steps}]}]);
    }
    if let Some(suppression) = &finding.suppression {
        let kind = if suppression.kind == "inline" { "inSource" } else { "external" };
        result["suppressions"] = json!([{"kind": kind, "justification": suppression.reason}]);
    }
    if let Some(comparison) = &report.comparison {
        let state = if comparison.new.contains(&finding.fingerprint) { "new" } else { "unchanged" };
        result["baselineState"] = json!(state);
    }
    result
}

fn physical(location: &Location) -> Value {
    json!({
        "artifactLocation": artifact(&location.path),
        "region": {
            "startLine": location.start_line,
            "startColumn": location.start_column,
            "endLine": location.end_line,
            "endColumn": location.end_column,
        },
    })
}

fn artifact(path: &str) -> Value {
    json!({"uri": percent_encoded(path), "uriBaseId": "%SRCROOT%"})
}

fn percent_encoded(path: &str) -> String {
    let mut out = String::new();
    for byte in path.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~' | b'/' | b'@' | b'+') {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}
