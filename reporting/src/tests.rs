use super::*;
use codeforge_analyzer::analyze_sources;
use codeforge_core::{Config, Language};
use serde_json::Value;

fn sample() -> Report {
    let source = "import os\nimport hashlib\nos.system('ls ' + request.args['d'])\nhashlib.md5(b'x')  # codeforge:ignore CF-S0401 -- cache | key\n";
    let rules = codeforge_rules::RuleSet::builtin();
    analyze_sources(vec![("src/=näme, 1.py".into(), Language::Python, source.into())], &Config::default(), &rules)
        .unwrap()
}

#[test]
fn json_round_trips() {
    let report = sample();
    let text = render(&report, Format::Json);
    let back: Report = serde_json::from_str(&text).unwrap();
    assert_eq!(render(&back, Format::Json), text);
}

#[test]
fn sarif_has_the_required_structure() {
    let log: Value = serde_json::from_str(&render(&sample(), Format::Sarif)).unwrap();
    let run = &log["runs"][0];
    assert_eq!(log["version"], "2.1.0");
    let results = run["results"].as_array().unwrap();
    assert_eq!(results.len(), 2);
    for result in results {
        let index = result["ruleIndex"].as_u64().unwrap() as usize;
        assert_eq!(run["tool"]["driver"]["rules"][index]["id"], result["ruleId"]);
        assert_eq!(result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"], "src/%3Dn%C3%A4me%2C%201.py");
    }
    assert_eq!(results[0]["ruleId"], "CF-S0102");
    assert_eq!(results[0]["codeFlows"][0]["threadFlows"][0]["locations"].as_array().unwrap().len(), 2);
    assert_eq!(results[1]["suppressions"][0]["justification"], "cache | key");
}

#[test]
fn csv_quotes_fields_and_defuses_formulas() {
    let mut report = sample();
    report.findings[0].message = "=cmd()|'a', \"b\"".into();
    let text = render(&report, Format::Csv);
    let lines: Vec<&str> = text.split("\r\n").collect();
    assert_eq!(lines.len(), 4);
    assert!(lines[1].contains("\"'=cmd()|'a', \"\"b\"\"\""), "{}", lines[1]);
    assert!(lines[1].contains("\"src/=näme, 1.py\""));
    assert!(lines[2].contains(",true,cache | key,"));
}

#[test]
fn markdown_escapes_foreign_text() {
    let mut report = sample();
    report.project.name = "<img src=x> *a*".into();
    let text = render(&report, Format::Markdown);
    assert!(text.starts_with("# CodeForge report: &lt;img src=x> \\*a\\*\n"));
    assert!(text.contains("**Quality gate: failed**"));
    assert!(text.contains("| critical | CF-S0102 | `src/=näme, 1.py:3` |"));
}

#[test]
fn formats_are_found_by_name_and_extension() {
    assert_eq!("sarif".parse(), Ok(Format::Sarif));
    assert!("pdf".parse::<Format>().unwrap_err().contains("markdown"));
    assert_eq!(Format::from_file_name("out/report.MD"), Some(Format::Markdown));
    assert_eq!((effort(0), effort(125), effort(1000)), ("0min".into(), "2h 5min".into(), "2d 40min".into()));
}

#[test]
fn html_escapes_foreign_text_and_loads_nothing() {
    let mut report = sample();
    let attack = "<script>alert(1)</script>\"'";
    report.project.name = attack.into();
    let finding = &mut report.findings[0];
    finding.message = format!("`{attack}` {attack}");
    finding.location.path = attack.into();
    finding.snippet.lines = vec![attack.into(), "\u{202e}abc".into()];
    finding.evidence[0].code = attack.into();
    report.findings[1].suppression.as_mut().unwrap().reason = attack.into();
    let page = render(&report, Format::Html);
    assert!(!page.contains("<script>alert") && !page.contains('\u{202e}'));
    assert_eq!(page.matches("<script>").count(), 1);
    assert!(!page.contains("http://") && !page.contains("https://"));
    assert!(
        page.contains("Quality gate failed")
            && page.contains("CF-S0102")
            && page.contains("data-severity=\"critical\"")
    );
}
