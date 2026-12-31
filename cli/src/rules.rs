//! `codeforge rules ...`

use crate::{ConfigFile, Failure, Outcome, style};
use anstream::println;
use clap::Subcommand;
use codeforge_analyzer::run_rule_tests;
use codeforge_core::{Config, Language};
use codeforge_rules::{Rule, RuleSet};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

#[derive(Subcommand)]
pub enum RulesCommand {
    /// List all rules, including those of configured packs
    List {
        #[command(flatten)]
        config: ConfigFile,
        /// Only rules for this language
        #[arg(long, short)]
        language: Option<Language>,
        /// Only rules of this category, e.g. injection
        #[arg(long)]
        category: Option<codeforge_core::Category>,
        /// Print JSON
        #[arg(long)]
        json: bool,
    },
    /// Explain one rule
    Show {
        id: String,
        #[command(flatten)]
        config: ConfigFile,
    },
    /// Check rule packs and run the examples in them
    Validate {
        /// Pack files or directories [default: the built-in packs and those of codeforge.toml]
        packs: Vec<PathBuf>,
        #[command(flatten)]
        config: ConfigFile,
    },
}

pub fn load(config: &Config) -> Result<RuleSet, Failure> {
    RuleSet::load(config).map_err(|errors| {
        let lines: Vec<String> = errors.iter().map(|e| format!("  {e}")).collect();
        Failure::usage(format!(
            "{} in rules or their configuration:\n{}",
            count(errors.len(), "problem"),
            lines.join("\n")
        ))
    })
}

pub fn count(n: usize, noun: &str) -> String {
    format!("{n} {noun}{}", if n == 1 { "" } else { "s" })
}

pub fn run(command: RulesCommand) -> Outcome {
    match command {
        RulesCommand::List { config, language, category, json } => {
            let set = load(&config.load(Path::new("."))?)?;
            let selected = set.rules.iter().enumerate().filter(|(_, r)| {
                language.is_none_or(|l| r.languages.contains(&l)) && category.is_none_or(|c| r.category == c)
            });
            if json {
                let list: Vec<_> = selected.map(|(i, _)| set.describe(i)).collect();
                println!("{}", serde_json::to_string_pretty(&list).expect("rules are serializable"));
                return Ok(ExitCode::SUCCESS);
            }
            let mut total = 0;
            for (i, rule) in selected {
                let state = if set.is_enabled(i) { String::new() } else { style::dim("  (disabled)") };
                println!(
                    "{:<10} {} {:<21} {}{state}",
                    rule.id,
                    style::severity(rule.severity),
                    rule.category.id(),
                    rule.title
                );
                total += 1;
            }
            println!("\n{}", count(total, "rule"));
        }
        RulesCommand::Show { id, config } => {
            let set = load(&config.load(Path::new("."))?)?;
            let position = set.rules.iter().position(|r| r.id.eq_ignore_ascii_case(&id));
            let position = position
                .ok_or_else(|| Failure::usage(format!("there is no rule `{id}`; `codeforge rules list` shows all")))?;
            show(&set, position);
        }
        RulesCommand::Validate { packs, config } => return validate(packs, &config),
    }
    Ok(ExitCode::SUCCESS)
}

fn show(set: &RuleSet, position: usize) {
    let rule = &set.rules[position];
    let pack = &set.packs[set.pack_of[position]];
    let languages: Vec<&str> = rule.languages.iter().map(|l| l.id()).collect();
    println!("{} {}\n", style::bold(&rule.id), style::bold(&rule.title));
    println!("Severity     {}", rule.severity);
    println!("Confidence   {}", rule.confidence);
    println!("Assessment   {}", rule.assessment);
    println!("Category     {} ({})", rule.category, rule.category.domain());
    if let Some(cwe) = &rule.cwe {
        println!("Weakness     {cwe}");
    }
    println!("Languages    {}", languages.join(", "));
    println!("Pack         {} {}", pack.id, pack.version);
    println!("Detection    {}", rule.detection());
    println!("State        {}\n", if set.is_enabled(position) { "active" } else { "disabled by the configuration" });
    println!("{}\n\nFix: {}", set.describe(position).message, rule.remediation);
    for test in &rule.tests {
        for (label, code) in [("Reported", &test.bad), ("Not reported", &test.good)] {
            if let Some(code) = code {
                println!("\n{label} ({}):", test.language);
                code.trim_end().lines().for_each(|line| println!("    {line}"));
            }
        }
    }
}

fn validate(packs: Vec<PathBuf>, file: &ConfigFile) -> Outcome {
    let explicit = !packs.is_empty();
    let mut config = if explicit && file.config.is_none() { Config::default() } else { file.load(Path::new("."))? };
    if let Some(missing) = packs.iter().find(|p| !p.exists()) {
        return Err(Failure::usage(format!("{} does not exist", missing.display())));
    }
    config.rules.packs.extend(packs);
    let set = load(&config)?;
    // With explicit packs, the built-in rules are only there to detect conflicts.
    let selected: Vec<&Rule> = set.rules.iter().filter(|r| !explicit || !r.id.starts_with("CF-")).collect();
    let (examples, failures) = run_rule_tests(&set, selected.iter().copied());
    for failure in &failures {
        println!("{} {} test {}: {}", style::red("failed"), failure.rule, failure.test, failure.message);
    }
    let untested = selected.iter().filter(|r| r.tests.is_empty()).count();
    println!("{}, {}, {}", count(selected.len(), "rule"), count(examples, "example"), count(failures.len(), "failure"));
    if untested > 0 && explicit {
        println!("{}", style::yellow(&format!("{} without examples", count(untested, "rule"))));
    }
    if failures.is_empty() { Ok(ExitCode::SUCCESS) } else { Err(Failure::usage("the examples do not match the rules")) }
}
