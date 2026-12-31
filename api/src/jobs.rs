//! Runs analyses one after the other in the background.

use crate::App;
use crate::error::{ApiError, ApiResult};
use crate::git;
use codeforge_analyzer::{Diagnostic, Options, Phase, Report, analyze_path};
use codeforge_core::{Config, config::CONFIG_FILE};
use codeforge_rules::RuleSet;
use codeforge_storage::{Project, Source, Status};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::Semaphore;

const MAX_WAITING: usize = 20;
/// Repositories cannot make the server read larger files.
const MAX_FILE_SIZE_KB: u64 = 2048;
const MAX_CLONE_MB: u64 = 1024;
/// Members are strangers. Their projects must not keep the server busy for long.
const MEMBER_CLONE_MB: u64 = 300;
const MEMBER_SOURCE_MB: u64 = 30;
const MEMBER_TIME: Duration = Duration::from_secs(180);

pub struct Jobs {
    /// An analysis uses all cores and several could exhaust the memory.
    turn: Semaphore,
    /// Running and waiting analyses by project, with its owner and what they are doing.
    active: Mutex<HashMap<i64, (Option<i64>, String)>>,
}

impl Default for Jobs {
    fn default() -> Jobs {
        Jobs { turn: Semaphore::new(1), active: Mutex::default() }
    }
}

/// Frees the project when the analysis ends, however it ends.
struct Entry {
    app: App,
    project: i64,
}

impl Drop for Entry {
    fn drop(&mut self) {
        if let Ok(mut active) = self.app.jobs.active.lock() {
            active.remove(&self.project);
        }
    }
}

impl Jobs {
    /// What the current analysis of a project is doing.
    pub fn progress(&self, project: i64) -> Option<String> {
        self.active.lock().ok()?.get(&project).map(|(_, text)| text.clone())
    }

    fn show(&self, project: i64, text: String) {
        if let Ok(mut active) = self.active.lock()
            && let Some(entry) = active.get_mut(&project)
        {
            entry.1 = text;
        }
    }
}

/// Files of an uploaded folder, and remarks about those that could not be stored.
pub type Uploaded = (Checkout, Vec<Diagnostic>);

/// Starts an analysis and returns its id.
pub async fn start(app: &App, project: Project, uploaded: Option<Uploaded>) -> ApiResult<i64> {
    match project.source {
        Source::Upload => {
            return Err(ApiError::conflict("This project receives its reports from a build. Upload a report instead"));
        }
        Source::Folder if uploaded.is_none() => {
            return Err(ApiError::conflict("Choose the folder again. The server does not keep the files"));
        }
        _ => {}
    }
    if let Some(owner) = project.owner {
        check_storage(app).await?;
        if !app.limits.analyses.take(owner)? {
            return Err(ApiError::too_many("You have started many analyses. Try again in an hour"));
        }
    }
    {
        let mut active = app.jobs.active.lock().map_err(ApiError::internal)?;
        if active.contains_key(&project.id) {
            return Err(ApiError::conflict("An analysis of this project is already running"));
        }
        if project.owner.is_some() && active.values().any(|(owner, _)| *owner == project.owner) {
            return Err(ApiError::conflict("Another analysis of yours is running. Try again when it is done"));
        }
        if active.len() >= MAX_WAITING {
            return Err(ApiError::too_many("Too many analyses are waiting. Try again later"));
        }
        active.insert(project.id, (project.owner, "Waiting for other analyses".into()));
    }
    let entry = Entry { app: app.clone(), project: project.id };
    let id = app.database.begin_analysis(project.id, Status::Queued).await?;
    tokio::spawn(async move {
        let app = entry.app.clone();
        if let Err(message) = run(&app, &project, id, uploaded).await
            && let Err(e) = app.database.fail_analysis(id, &message).await
        {
            eprintln!("error: analysis {id} failed ({message}) and could not be marked as failed: {e}");
        }
    });
    Ok(id)
}

/// Results of members must not fill the disk.
pub async fn check_storage(app: &App) -> ApiResult<()> {
    if app.database.size().await? as u64 >= app.storage_limit_mb * 1024 * 1024 {
        eprintln!("warning: the database has reached the limit of {} MB", app.storage_limit_mb);
        return Err(ApiError::too_many("The storage of this server is full. Try again another day"));
    }
    Ok(())
}

pub fn remove_cache(app: &App, project: i64) {
    let cache = cache_directory(&app.data, project);
    if cache.exists()
        && let Err(e) = std::fs::remove_dir_all(&cache)
    {
        eprintln!("warning: cannot remove {}: {e}", cache.display());
    }
}

async fn run(app: &App, project: &Project, id: i64, uploaded: Option<Uploaded>) -> Result<(), String> {
    let _turn = app.jobs.turn.acquire().await.map_err(|e| e.to_string())?;
    app.database.analysis_running(id).await.map_err(|e| e.to_string())?;
    let packs = app.database.packs().await.map_err(|e| e.to_string())?;
    let packs: Vec<(String, String)> = packs.into_iter().map(|p| (p.name, p.content)).collect();

    let mut checkout = None;
    let mut remarks = Vec::new();
    let (root, cache, revision) = match &project.source {
        Source::Upload => return Err("This project has no source".into()),
        Source::Folder => {
            let (files, skipped) = uploaded.ok_or("The files of the folder are missing")?;
            let work = files.0.clone();
            (checkout, remarks) = (Some(files), skipped);
            (work, cache_directory(&app.data, project.id), None)
        }
        Source::Directory { path } => {
            let root = PathBuf::from(path);
            let cache = root.join(".codeforge");
            (root, cache, None)
        }
        Source::Git { url, branch } => {
            app.jobs.show(project.id, "Cloning the repository".into());
            let work = app.data.join("work").join(id.to_string());
            std::fs::create_dir_all(app.data.join("work")).map_err(|e| format!("cannot create a directory: {e}"))?;
            checkout = Some(Checkout(work.clone()));
            let limit = if project.owner.is_some() { MEMBER_CLONE_MB } else { MAX_CLONE_MB };
            let commit = git::clone(url, branch.as_deref(), &work, limit).await?;
            (work, cache_directory(&app.data, project.id), Some(commit))
        }
    };
    let task = {
        let (app, project) = (app.clone(), project.clone());
        tokio::task::spawn_blocking(move || analyze(&app, &project, &root, cache, &packs))
    };
    let mut report = task.await.map_err(|_| "The analysis stopped unexpectedly. The cause is in the server log.")??;
    report.diagnostics.append(&mut remarks);
    drop(checkout);
    app.database.finish_analysis(project.id, id, report, revision).await.map_err(|e| {
        eprintln!("error: analysis {id} could not be stored: {e}");
        "The result could not be stored. The cause is in the server log.".to_string()
    })
}

/// Working copy that disappears after use.
pub struct Checkout(pub PathBuf);

impl Drop for Checkout {
    fn drop(&mut self) {
        if let Err(e) = std::fs::remove_dir_all(&self.0)
            && e.kind() != std::io::ErrorKind::NotFound
        {
            eprintln!("warning: cannot remove {}: {e}", self.0.display());
        }
    }
}

fn cache_directory(data: &Path, project: i64) -> PathBuf {
    data.join("cache").join(project.to_string())
}

fn analyze(
    app: &App,
    project: &Project,
    root: &Path,
    cache: PathBuf,
    packs: &[(String, String)],
) -> Result<Report, String> {
    let mut config = if project.config.trim().is_empty() {
        Config::discover(root)
    } else {
        Config::from_toml(&project.config, &root.join(CONFIG_FILE))
    }
    .map_err(|e| e.to_string())?;
    if matches!(project.source, Source::Git { .. } | Source::Folder) {
        confine(&mut config, root)?;
    }
    config.project.name = Some(project.name.clone());
    if app.threads > 0 {
        config.analysis.threads = app.threads;
    }
    let rules = RuleSet::load_with(&config, packs)
        .map_err(|errors| errors.iter().map(ToString::to_string).collect::<Vec<_>>().join("\n"))?;
    let progress = |phase| app.jobs.show(project.id, describe(phase));
    let options = Options {
        cache: config.analysis.cache.then_some(cache),
        keep_sources: true,
        progress: Some(&progress),
        max_source_mb: project.owner.map(|_| MEMBER_SOURCE_MB),
        deadline: project.owner.map(|_| Instant::now() + MEMBER_TIME),
        ..Default::default()
    };
    analyze_path(root, &config, &rules, &options).map_err(|e| e.to_string())
}

/// The configuration of a repository or folder comes from strangers.
fn confine(config: &mut Config, root: &Path) -> Result<(), String> {
    config.analysis.max_file_size_kb = config.analysis.max_file_size_kb.min(MAX_FILE_SIZE_KB);
    config.analysis.threads = 0;
    let root = root.canonicalize().map_err(|e| format!("cannot read the working copy: {e}"))?;
    let inside = |pack: &PathBuf| pack.canonicalize().is_ok_and(|p| p.starts_with(&root));
    match config.rules.packs.iter().all(inside) {
        true => Ok(()),
        false => Err("Stopped: the configuration names a rule pack outside of the project".into()),
    }
}

pub fn describe(phase: Phase) -> String {
    match phase {
        Phase::Discovering => "Looking for source files".into(),
        Phase::Analyzing { done, total } => format!("Analyzing files, {done} of {total} done"),
        Phase::Connecting => "Connecting files, tracing data flow".into(),
        Phase::Auditing => "Looking up known vulnerabilities".into(),
        Phase::Finishing => "Preparing the report".into(),
    }
}

/// Working copies of analyses that were interrupted.
pub fn clean_up(app: &Arc<crate::Server>) {
    let work = app.data.join("work");
    if work.exists() {
        drop(Checkout(work));
    }
}
