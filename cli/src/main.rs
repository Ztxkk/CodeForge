//! `codeforge`: Analyze. Secure. Improve.
//!
//! Exit codes: 0 success, 1 quality gate failed, 2 wrong usage or configuration,
//! 3 the analysis could not be completed.

mod local;
mod rules;
mod scan;
mod server;
mod style;

use anstream::{eprintln, print, println};
use clap::{Args, Parser, Subcommand};
use codeforge_core::{Config, Language, config::CONFIG_FILE};
use codeforge_languages::{Support, frontend};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

/// Failure with the exit code it leads to.
pub struct Failure {
    code: u8,
    message: String,
}

impl Failure {
    /// The command line, configuration or a rule pack is wrong.
    pub fn usage(message: impl ToString) -> Failure {
        Failure { code: 2, message: message.to_string() }
    }

    /// The input is fine, but the work could not be done.
    pub fn runtime(message: impl ToString) -> Failure {
        Failure { code: 3, message: message.to_string() }
    }
}

pub type Outcome = Result<ExitCode, Failure>;

#[derive(Parser)]
#[command(
    name = "codeforge",
    bin_name = "codeforge",
    version,
    about = "Analyze. Secure. Improve.",
    long_about = "Static analysis and security scanning for 13 languages."
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Analyze a directory or file
    Scan(Box<scan::ScanArgs>),
    /// Create a report from the latest scan
    Report(local::ReportArgs),
    /// List earlier scans and how the figures changed
    History(local::HistoryArgs),
    /// Explore the results in the browser of this computer
    Dashboard(local::DashboardArgs),
    /// Host CodeForge for a team, with accounts
    Serve(server::ServeArgs),
    /// Manage the users of a server
    #[command(subcommand)]
    User(server::UserCommand),
    /// List, explain and validate rules
    #[command(subcommand)]
    Rules(rules::RulesCommand),
    /// Create or check the configuration
    #[command(subcommand)]
    Config(ConfigCommand),
    /// Show what is supported for each language
    Languages {
        /// Print JSON
        #[arg(long)]
        json: bool,
    },
    /// Print the syntax tree of a file, for writing `query` rules
    Ast { file: PathBuf },
}

#[derive(Subcommand)]
enum ConfigCommand {
    /// Write a commented codeforge.toml with the default settings
    Init {
        #[arg(default_value = ".")]
        directory: PathBuf,
        /// Replace an existing file
        #[arg(long)]
        force: bool,
    },
    /// Check a configuration file and the rule packs it refers to
    Check(ConfigFile),
}

#[derive(Args)]
pub struct ConfigFile {
    /// Configuration file [default: codeforge.toml of the project, if there is one]
    #[arg(long, short, value_name = "FILE")]
    config: Option<PathBuf>,
}

impl ConfigFile {
    pub fn load(&self, root: &Path) -> Result<Config, Failure> {
        let config = match &self.config {
            Some(path) => Config::load(path),
            None => Config::discover(root),
        };
        config.map_err(Failure::usage)
    }
}

fn main() -> ExitCode {
    let outcome = match Cli::parse().command {
        Command::Scan(args) => scan::run(*args),
        Command::Report(args) => local::report(args),
        Command::History(args) => local::history(args),
        Command::Dashboard(args) => local::dashboard(args),
        Command::Serve(args) => server::run(args),
        Command::User(command) => server::user(command),
        Command::Rules(command) => rules::run(command),
        Command::Config(command) => config(command),
        Command::Languages { json } => languages(json),
        Command::Ast { file } => ast(&file),
    };
    outcome.unwrap_or_else(|failure| {
        eprintln!("{}: {}", style::red("error"), failure.message);
        ExitCode::from(failure.code)
    })
}

fn config(command: ConfigCommand) -> Outcome {
    match command {
        ConfigCommand::Init { directory, force } => {
            let path = directory.join(CONFIG_FILE);
            if path.exists() && !force {
                return Err(Failure::usage(format!("{} already exists; use --force to replace it", path.display())));
            }
            std::fs::write(&path, Config::template())
                .map_err(|e| Failure::runtime(format!("cannot write {}: {e}", path.display())))?;
            println!("Created {}", path.display());
        }
        ConfigCommand::Check(file) => {
            let config = file.load(Path::new("."))?;
            let rules = rules::load(&config)?;
            let active = (0..rules.rules.len()).filter(|r| rules.is_enabled(*r)).count();
            println!("The configuration is valid. {active} of {} rules are active.", rules.rules.len());
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn languages(json: bool) -> Outcome {
    let all: Vec<_> = Language::ALL.iter().map(|l| (*l, frontend(*l).capabilities())).collect();
    if json {
        let list: Vec<_> = all
            .iter()
            .map(|(language, capabilities)| {
                let mut entry = serde_json::to_value(capabilities).expect("capabilities are serializable");
                entry["id"] = language.id().into();
                entry["name"] = language.display_name().into();
                entry
            })
            .collect();
        println!("{}", serde_json::to_string_pretty(&list).expect("capabilities are serializable"));
        return Ok(ExitCode::SUCCESS);
    }
    println!(
        "{:<12} {:<9} {:<9} {:<13} {:<10} {:<11} {:<8}",
        "Language", "Syntax", "Symbols", "Control flow", "Data flow", "Cross-file", "Types"
    );
    let cell = |s: Support| match s {
        Support::Full => "yes",
        Support::Partial => "partial",
        Support::None => "-",
    };
    for (language, c) in &all {
        println!(
            "{:<12} {:<9} {:<9} {:<13} {:<10} {:<11} {:<8}",
            language.display_name(),
            cell(c.syntax),
            cell(c.symbols),
            cell(c.control_flow),
            cell(c.data_flow),
            cell(c.cross_file),
            cell(c.types)
        );
    }
    println!("\nLimitations:");
    for (language, c) in &all {
        for limitation in c.limitations {
            println!("  {}: {limitation}", language.display_name());
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn ast(file: &Path) -> Outcome {
    let language = Language::from_path(file).ok_or_else(|| {
        Failure::usage(format!("{}: the file extension belongs to no supported language", file.display()))
    })?;
    let source =
        std::fs::read_to_string(file).map_err(|e| Failure::runtime(format!("cannot read {}: {e}", file.display())))?;
    let tree = codeforge_languages::parse(language, &file.to_string_lossy(), &source);
    let mut out = String::new();
    let mut cursor = tree.walk();
    let mut depth = 0;
    'walk: loop {
        let node = cursor.node();
        if node.is_named() {
            let field = cursor.field_name().map(|f| format!("{f}: ")).unwrap_or_default();
            let start = node.start_position();
            let text = if node.named_child_count() == 0 {
                format!("  {:?}", &source[node.byte_range()])
            } else {
                String::new()
            };
            out.push_str(&format!(
                "{}{field}({})  {}:{}{text}\n",
                "  ".repeat(depth),
                node.kind(),
                start.row + 1,
                start.column + 1
            ));
        }
        if cursor.goto_first_child() {
            depth += 1;
            continue;
        }
        while !cursor.goto_next_sibling() {
            if !cursor.goto_parent() {
                break 'walk;
            }
            depth -= 1;
        }
    }
    print!("{out}");
    Ok(ExitCode::SUCCESS)
}
