//! Runs the examples that rules carry.

use crate::analyze_sources;
use codeforge_core::{Config, Language};
use codeforge_rules::{Rule, RuleSet};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleTestFailure {
    pub rule: String,
    /// 1-based number of the test.
    pub test: usize,
    pub message: String,
}

/// Checks that every `bad` example produces a finding of its rule and no `good` one does.
/// Returns the number of examples and the failures.
pub fn run_rule_tests<'r>(rules: &RuleSet, selection: impl Iterator<Item = &'r Rule>) -> (usize, Vec<RuleTestFailure>) {
    let config = Config::default();
    let mut examples = 0;
    let mut failures = Vec::new();
    for rule in selection {
        for (n, test) in rule.tests.iter().enumerate() {
            let mut fail =
                |message: String| failures.push(RuleTestFailure { rule: rule.id.clone(), test: n + 1, message });
            if test.bad.is_none() && test.good.is_none() {
                fail("needs a `bad` or a `good` example".into());
            }
            for (code, expected) in [(&test.bad, true), (&test.good, false)] {
                let Some(code) = code else { continue };
                examples += 1;
                let path = format!("example.{}", extension(test.language));
                match analyze_sources(vec![(path, test.language, code.clone())], &config, rules) {
                    Ok(report) => {
                        let hits: Vec<_> = report.findings.iter().filter(|f| f.rule_id == rule.id).collect();
                        match (hits.first(), expected) {
                            (None, true) => fail("the `bad` example produces no finding".into()),
                            (Some(hit), false) => fail(format!(
                                "the `good` example produces a finding in line {}: {}",
                                hit.location.start_line, hit.message
                            )),
                            _ => {}
                        }
                        for problem in &report.diagnostics {
                            fail(format!(
                                "example cannot be analyzed as {}: {}",
                                test.language.display_name(),
                                problem.message
                            ));
                        }
                    }
                    Err(e) => fail(e.to_string()),
                }
            }
        }
    }
    (examples, failures)
}

fn extension(language: Language) -> &'static str {
    match language {
        Language::Java => "java",
        Language::Kotlin => "kt",
        Language::Python => "py",
        Language::JavaScript => "js",
        Language::TypeScript => "ts",
        Language::C => "c",
        Language::Cpp => "cpp",
        Language::CSharp => "cs",
        Language::Go => "go",
        Language::Rust => "rs",
        Language::Php => "php",
        Language::Lua => "lua",
        Language::Sql => "sql",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::native::{FILE_CHECKS, PROJECT_CHECKS};
    use codeforge_rules::Matcher;
    use std::collections::BTreeSet;

    #[test]
    fn builtin_rules_pass_their_examples() {
        let rules = RuleSet::builtin();
        let (examples, failures) = run_rule_tests(&rules, rules.rules.iter());
        let text: Vec<String> = failures.iter().map(|f| format!("{} #{}: {}", f.rule, f.test, f.message)).collect();
        assert!(failures.is_empty(), "{} of {examples} failed\n{}", failures.len(), text.join("\n"));
        assert!(examples > 150);
    }

    #[test]
    fn native_rules_and_checks_correspond() {
        let rules = RuleSet::builtin();
        let used: BTreeSet<&str> = rules
            .rules
            .iter()
            .flat_map(|r| &r.matchers)
            .filter_map(|m| match m {
                Matcher::Native(name) => Some(name.as_str()),
                _ => None,
            })
            .collect();
        let implemented: BTreeSet<&str> = FILE_CHECKS.iter().chain(PROJECT_CHECKS).copied().collect();
        assert_eq!(used, implemented);
    }

    /// Rules that need several files or large inputs have tests of their own.
    #[test]
    fn every_other_builtin_rule_has_examples() {
        let rules = RuleSet::builtin();
        let without: Vec<&str> = rules.rules.iter().filter(|r| r.tests.is_empty()).map(|r| r.id.as_str()).collect();
        assert_eq!(
            without,
            [
                "CF-S0801", "CF-M0301", "CF-M0302", "CF-M0303", "CF-M0304", "CF-M0305", "CF-M0306", "CF-M0307",
                "CF-M0401", "CF-M0501"
            ]
        );
    }
}
