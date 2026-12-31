//! Results that `codeforge scan` keeps next to the project, and the commands that use them.

use crate::{Failure, Outcome, style};
use anstream::{eprintln, println};
use clap::Args;
use codeforge_analyzer::Report;
use codeforge_api::storage::{Analysis, Database, Project, ProjectChange, Source, Status, StorageError};
use codeforge_api::{Access, Settings, serve};
use codeforge_reporting::{Format, effort, render};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

const SLUG: &str = "project";

#[derive(Args)]
pub struct ReportArgs {
    /// Directory that was scanned
    #[arg(default_value = ".")]
    path: PathBuf,
    /// Format: json, sarif, csv, markdown or html
    #[arg(long, short, value_name = "FORMAT")]
    format: Option<Format>,
    /// File to write [default: standard output]; the extension selects the format
    #[arg(long, short, value_name = "FILE")]
    output: Option<PathBuf>,
    /// Number of the analysis as shown by `codeforge history` [default: the latest]
    #[arg(long, value_name = "NUMBER")]
    analysis: Option<i64>,
}

#[derive(Args)]
pub struct HistoryArgs {
    /// Directory that was scanned
    #[arg(default_value = ".")]
    path: PathBuf,
    /// Print JSON
    #[arg(long)]
    json: bool,
}

#[derive(Args)]
pub struct DashboardArgs {
    /// Directory that was scanned
    #[arg(default_value = ".")]
    path: PathBuf,
    /// Port on this computer
    #[arg(long, short, default_value_t = 8686)]
    port: u16,
}

/// Directory for local data of a project.
pub fn data_directory(root: &Path) -> PathBuf {
    let base = if root.is_file() { root.parent().unwrap_or(Path::new(".")) } else { root };
    base.join(".codeforge")
}

pub fn wait<T>(work: impl Future<Output = Result<T, Failure>>) -> Result<T, Failure> {
    let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build();
    runtime.map_err(|e| Failure::runtime(format!("cannot start: {e}")))?.block_on(work)
}

impl From<StorageError> for Failure {
    fn from(error: StorageError) -> Failure {
        Failure::runtime(error)
    }
}

/// Keeps a report and returns the number of new and fixed findings since the one before.
pub fn keep(root: &Path, report: Report) -> Result<Option<(u32, u32)>, Failure> {
    let data = data_directory(root);
    let prepare = || {
        std::fs::create_dir_all(&data)?;
        let ignore = data.join(".gitignore");
        if ignore.exists() { Ok(()) } else { std::fs::write(ignore, "*\n") }
    };
    prepare().map_err(|e| Failure::runtime(format!("cannot write to {}: {e}", data.display())))?;
    wait(async {
        let database = Database::open_file(&data.join("codeforge.db")).await?;
        let absolute = std::path::absolute(root).unwrap_or_else(|_| root.to_path_buf());
        let change = ProjectChange {
            name: report.project.name.clone(),
            source: Source::Directory { path: absolute.to_string_lossy().into_owned() },
            public: false,
            config: String::new(),
        };
        let project = match database.project(SLUG).await? {
            Some(project) => {
                database.update_project(project.id, &change).await?;
                project
            }
            None => database.add_project(SLUG, &change, None).await?,
        };
        let id = database.add_report(project.id, report, None).await?;
        let analysis = database.analysis(project.id, id).await?;
        Ok(analysis.and_then(|a| a.overview).and_then(|o| o.changes))
    })
}

async fn open(root: &Path) -> Result<(Database, Project), Failure> {
    let path = data_directory(root).join("codeforge.db");
    let missing = || Failure::usage(format!("there are no results for {}; run `codeforge scan` first", root.display()));
    if !path.is_file() {
        return Err(missing());
    }
    let database = Database::open_file(&path).await?;
    let project = database.project(SLUG).await?.ok_or_else(missing)?;
    Ok((database, project))
}

pub fn report(args: ReportArgs) -> Outcome {
    let by_name = args.output.as_ref().and_then(|p| Format::from_file_name(&p.to_string_lossy()));
    let format = args.format.or(by_name).ok_or_else(|| {
        Failure::usage("choose a format with --format, or a file with the extension .json, .sarif, .csv, .md or .html")
    })?;
    let report = wait(async {
        let (database, project) = open(&args.path).await?;
        let analysis = match args.analysis {
            Some(id) => database.analysis(project.id, id).await?,
            None => database.latest(project.id).await?,
        };
        let analysis =
            analysis.ok_or_else(|| Failure::usage("there is no such analysis; `codeforge history` lists all"))?;
        database.report(analysis.id).await?.ok_or_else(|| {
            Failure::usage(format!("only the figures of analysis {} are still stored, not its report", analysis.id))
        })
    })?;
    let text = render(&report, format);
    match &args.output {
        Some(path) => {
            std::fs::write(path, text)
                .map_err(|e| Failure::runtime(format!("cannot write {}: {e}", path.display())))?;
            eprintln!("Report written to {}", path.display());
        }
        None => {
            // The reader may have gone, as with `| head`.
            let _ = std::io::stdout().write_all(text.as_bytes());
        }
    }
    Ok(ExitCode::SUCCESS)
}

pub fn history(args: HistoryArgs) -> Outcome {
    let analyses = wait(async {
        let (database, project) = open(&args.path).await?;
        Ok(database.analyses(project.id, 200).await?)
    })?;
    if args.json {
        println!("{}", serde_json::to_string_pretty(&analyses).expect("analyses are serializable"));
        return Ok(ExitCode::SUCCESS);
    }
    println!(
        "{:>4}  {:<20} {:>8} {:>6} {:>6}  {:<8} {:>10} {:>12} {:>9}  Gate",
        "No.", "Date (UTC)", "Findings", "New", "Fixed", "Ratings", "Debt", "Duplication", "Lines"
    );
    analyses.iter().for_each(|a| println!("{}", line(a)));
    Ok(ExitCode::SUCCESS)
}

fn line(analysis: &Analysis) -> String {
    let date = analysis.created_at.replace('T', " ").replace('Z', "");
    let Some(o) = &analysis.overview else {
        let state = if analysis.status == Status::Failed { "failed" } else { "not finished" };
        return format!("{:>4}  {date:<20} {state}", analysis.id);
    };
    let (new, fixed) = o.changes.map_or(("-".into(), "-".into()), |(new, fixed)| (new.to_string(), fixed.to_string()));
    let ratings = [o.ratings.security, o.ratings.reliability, o.ratings.maintainability];
    let ratings: Vec<String> = ratings.iter().map(|r| r.map_or("-".into(), |r| r.to_string())).collect();
    format!(
        "{:>4}  {date:<20} {:>8} {new:>6} {fixed:>6}  {:<8} {:>10} {:>10} % {:>9}  {}",
        analysis.id,
        o.summary.findings,
        ratings.join(" "),
        effort(o.summary.debt_minutes),
        o.summary.duplication_percent,
        o.summary.code_lines,
        if o.gate.passed { style::green("passed") } else { style::red("failed") }
    )
}

pub fn dashboard(args: DashboardArgs) -> Outcome {
    wait(async {
        let (database, _) = open(&args.path).await?;
        let listener = crate::server::listen(&format!("127.0.0.1:{}", args.port)).await?;
        println!("Dashboard: {}\nPress Ctrl+C to stop.", style::bold(&format!("http://localhost:{}", args.port)));
        let settings = Settings {
            access: Access::Local,
            data: data_directory(&args.path),
            behind_proxy: false,
            secure: false,
            threads: 0,
            registration: false,
            operator: String::new(),
            contact: String::new(),
            storage_limit_mb: 0,
        };
        serve(listener, database, settings).await.map_err(Failure::runtime)
    })?;
    Ok(ExitCode::SUCCESS)
}
