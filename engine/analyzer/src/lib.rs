//! Analysis pipeline.
//!
//! 1. Discovery lists the source files.
//! 2. Every file is analysed on its own, in parallel. The result is small, serialisable and
//!    cached, so unchanged files cost only a hash.
//! 3. The project stage connects the files: calls, taint paths, dependencies, clones.
//! 4. Findings get their location, code excerpt, fingerprint and suppression state.
//!
//! The report depends only on the input, not on thread scheduling or cache state.

mod cache;
mod duplicates;
mod file;
mod identifiers;
mod locate;
mod metrics;
mod native;
mod project;
mod report;
mod suppress;
mod testing;
mod walk;

pub use codeforge_dependencies::{Auditor, Dependency, OSV_ENDPOINT};
pub use codeforge_semantic::DependencyGraph;
pub use report::*;
pub use testing::{RuleTestFailure, run_rule_tests};

use cache::Cache;
use codeforge_core::discovery::{self, Discovery};
use codeforge_core::{Config, ConfigError, Language, Span, time};
use codeforge_rules::RuleSet;
use file::FileAnalysis;
use rayon::prelude::*;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Instant, SystemTime};

/// Deeply nested code needs deep recursion. The memory is reserved, not used.
const STACK_SIZE: usize = 64 * 1024 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum AnalyzeError {
    #[error("`{0}` does not exist")]
    NotFound(PathBuf),
    #[error(transparent)]
    Config(#[from] ConfigError),
    #[error("cannot start worker threads: {0}")]
    Threads(String),
    #[error("the source code has more than {0} MB, which is the limit here")]
    TooLarge(u64),
    #[error("the analysis took longer than allowed here")]
    TooSlow,
    #[error(transparent)]
    Audit(#[from] codeforge_dependencies::AuditError),
}

/// Progress of a running analysis.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    Discovering,
    Analyzing { done: usize, total: usize },
    Connecting,
    Auditing,
    Finishing,
}

#[derive(Default)]
pub struct Options<'o> {
    /// Directory for cached results. `None` disables the cache.
    pub cache: Option<PathBuf>,
    pub baseline: Option<&'o Report>,
    /// Looks up known vulnerabilities. This sends package names to a service.
    pub auditor: Option<&'o Auditor>,
    /// Adds the text of all files to the report, with secrets blanked out.
    pub keep_sources: bool,
    /// Refuses projects with more source code, in megabytes.
    pub max_source_mb: Option<u64>,
    /// Gives up when the files have not been analyzed by then.
    pub deadline: Option<Instant>,
    /// Called from worker threads.
    pub progress: Option<&'o (dyn Fn(Phase) + Sync)>,
}

impl Options<'_> {
    fn expired(&self) -> bool {
        self.deadline.is_some_and(|d| Instant::now() > d)
    }

    fn report(&self, phase: Phase) {
        if let Some(progress) = self.progress {
            progress(phase);
        }
    }
}

/// Where the text of a source file comes from.
enum Origin {
    Disk(PathBuf),
    Memory(Arc<str>),
}

struct SourceFile {
    path: String,
    language: Language,
    origin: Origin,
}

struct Manifest {
    path: String,
    text: Result<String, String>,
}

/// Input of an analysis after discovery.
struct Sources {
    files: Vec<SourceFile>,
    manifests: Vec<Manifest>,
    diagnostics: Vec<Diagnostic>,
}

/// Analyses a directory or a single file.
pub fn analyze_path(root: &Path, config: &Config, rules: &RuleSet, options: &Options) -> Result<Report, AnalyzeError> {
    let started = (SystemTime::now(), Instant::now());
    options.report(Phase::Discovering);
    if !root.exists() {
        return Err(AnalyzeError::NotFound(root.to_path_buf()));
    }
    let Discovery { files, manifests, skipped } = discovery::discover(root, config)?;
    if let Some(limit) = options.max_source_mb {
        let paths = files.iter().map(|f| &f.absolute).chain(manifests.iter().map(|m| &m.absolute));
        if paths.map(|p| p.metadata().map_or(0, |m| m.len())).sum::<u64>() > limit * 1024 * 1024 {
            return Err(AnalyzeError::TooLarge(limit));
        }
    }
    let sources = Sources {
        files: files
            .into_iter()
            .map(|f| SourceFile { path: f.relative, language: f.language, origin: Origin::Disk(f.absolute) })
            .collect(),
        manifests: manifests
            .into_iter()
            .map(|m| Manifest {
                path: m.relative,
                text: std::fs::read_to_string(&m.absolute).map_err(|e| e.to_string()),
            })
            .collect(),
        diagnostics: skipped
            .into_iter()
            .map(|s| Diagnostic { path: s.path, line: None, kind: DiagnosticKind::Skipped, message: s.reason })
            .collect(),
    };
    let name = config.project.name.clone().unwrap_or_else(|| project_name(root));
    run(name, sources, config, rules, options, started)
}

/// Analyses sources given as (path, language, text), without touching the file system.
pub fn analyze_sources(
    sources: Vec<(String, Language, String)>,
    config: &Config,
    rules: &RuleSet,
) -> Result<Report, AnalyzeError> {
    let mut files: Vec<SourceFile> = sources
        .into_iter()
        .map(|(path, language, text)| SourceFile { path, language, origin: Origin::Memory(text.into()) })
        .collect();
    files.sort_by(|a, b| a.path.cmp(&b.path));
    let sources = Sources { files, manifests: Vec::new(), diagnostics: Vec::new() };
    let name = config.project.name.clone().unwrap_or_else(|| "sources".into());
    run(name, sources, config, rules, &Options::default(), (SystemTime::now(), Instant::now()))
}

fn project_name(root: &Path) -> String {
    let absolute = std::fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    absolute.file_name().map_or_else(|| "project".into(), |n| n.to_string_lossy().into_owned())
}

fn run(
    name: String,
    sources: Sources,
    config: &Config,
    rules: &RuleSet,
    options: &Options,
    started: (SystemTime, Instant),
) -> Result<Report, AnalyzeError> {
    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(config.analysis.threads)
        .stack_size(STACK_SIZE)
        .thread_name(|i| format!("codeforge-{i}"))
        .build()
        .map_err(|e| AnalyzeError::Threads(e.to_string()))?;
    let mut report = pool.install(|| run_in_pool(name, sources, config, rules, options))?;
    report.analysis.started_at = time::rfc3339(time::unix_seconds(started.0));
    report.analysis.duration_ms = started.1.elapsed().as_millis() as u64;
    Ok(report)
}

/// Result of the per-file stage for one file.
struct Analyzed {
    path: String,
    language: Language,
    origin: Origin,
    hash: blake3::Hash,
    result: FileAnalysis,
}

enum Outcome {
    Done { analyzed: Box<Analyzed>, key: cache::Key, cached: bool, warning: Option<String> },
    Failed { path: String, kind: DiagnosticKind, message: String },
}

fn run_in_pool(
    name: String,
    sources: Sources,
    config: &Config,
    rules: &RuleSet,
    options: &Options,
) -> Result<Report, AnalyzeError> {
    let Sources { files, manifests, mut diagnostics } = sources;
    let warning =
        |message: String| Diagnostic { path: String::new(), line: None, kind: DiagnosticKind::Warning, message };
    let cache = options.cache.as_ref().filter(|_| config.analysis.cache).map(|dir| Cache::open(dir));
    let cache = cache.map(|(cache, note)| {
        diagnostics.extend(note.map(warning));
        cache
    });

    let salt =
        blake3::hash(format!("{}|{:?}|{}", engine_identity(), config.thresholds, rules.fingerprint()).as_bytes());
    let (total, done) = (files.len(), AtomicUsize::new(0));
    options.report(Phase::Analyzing { done: 0, total });
    let skip_generated = config.analysis.default_excludes;
    let outcomes: Vec<Outcome> = files
        .into_par_iter()
        .map(|file| {
            if options.expired() {
                return Outcome::Failed { path: file.path, kind: DiagnosticKind::Failure, message: String::new() };
            }
            let outcome = analyze_file(file, cache.as_ref(), &salt, rules, config, skip_generated);
            options.report(Phase::Analyzing { done: done.fetch_add(1, Ordering::Relaxed) + 1, total });
            outcome
        })
        .collect();
    if options.expired() {
        return Err(AnalyzeError::TooSlow);
    }

    let mut analyzed = Vec::new();
    let mut entries = Vec::new();
    let (mut cached_files, mut failed) = (0, 0);
    for outcome in outcomes {
        match outcome {
            Outcome::Done { analyzed: file, key, cached, warning } => {
                cached_files += u32::from(cached);
                if let Some(message) = warning {
                    diagnostics.push(Diagnostic {
                        path: file.path.clone(),
                        line: None,
                        kind: DiagnosticKind::Warning,
                        message,
                    });
                }
                if cache.is_some() && !cached {
                    match postcard::to_stdvec(&file.result) {
                        Ok(bytes) => entries.push((file.path.clone(), key, bytes)),
                        Err(e) => {
                            diagnostics.push(warning_for(&file.path, format!("the result cannot be cached: {e}")))
                        }
                    }
                }
                analyzed.push(*file);
            }
            Outcome::Failed { path, kind, message } => {
                failed += u32::from(kind == DiagnosticKind::Failure);
                diagnostics.push(Diagnostic { path, line: None, kind, message });
            }
        }
    }
    if let (Some(cache), Some(first)) = (cache, analyzed.first())
        && !entries.is_empty()
    {
        // The root follows from any absolute path and its relative form.
        let root = match &first.origin {
            Origin::Disk(absolute) => absolute.ancestors().nth(first.path.split('/').count()).map(Path::to_path_buf),
            Origin::Memory(_) => None,
        };
        let exists = |path: &str| root.as_ref().is_some_and(|r| r.join(path).is_file());
        if let Err(e) = cache.save(entries, exists) {
            diagnostics.push(warning(format!("results could not be cached: {e}")));
        }
    }

    options.report(Phase::Connecting);
    let mut report = project::connect(name, &analyzed, manifests, config, rules, options, &mut diagnostics, failed)?;
    report.analysis.files_analyzed = analyzed.len() as u32;
    report.analysis.files_cached = cached_files;
    diagnostics.sort();
    report.diagnostics = diagnostics;
    Ok(report)
}

fn warning_for(path: &str, message: String) -> Diagnostic {
    Diagnostic { path: path.to_string(), line: None, kind: DiagnosticKind::Warning, message }
}

/// Distinguishes engine builds, so that results never outlive the code that made them.
fn engine_identity() -> String {
    let build = std::env::current_exe().and_then(std::fs::metadata).ok().map(|m| (m.len(), m.modified().ok()));
    format!("{} {build:?}", env!("CARGO_PKG_VERSION"))
}

fn read(origin: &Origin) -> Result<(Arc<str>, bool), String> {
    match origin {
        Origin::Memory(text) => Ok((text.clone(), false)),
        Origin::Disk(path) => {
            let bytes = std::fs::read(path).map_err(|e| e.to_string())?;
            if bytes.contains(&0) {
                return Err("binary file or unsupported encoding".into());
            }
            match String::from_utf8(bytes) {
                Ok(text) => Ok((text.into(), false)),
                Err(e) => Ok((String::from_utf8_lossy(e.as_bytes()).into(), true)),
            }
        }
    }
}

fn is_generated(text: &str) -> bool {
    text.lines()
        .take(10)
        .any(|l| l.contains("@generated") || (l.contains("DO NOT EDIT") && l.to_lowercase().contains("generated")))
}

/// `.h` is used for both languages. The parser for C copes badly with C++.
fn is_cpp_header(path: &str, text: &str) -> bool {
    const ONLY_CPP: &[&str] =
        &["class ", "namespace ", "template<", "template <", "using ", "public:", "private:", "protected:"];
    path.ends_with(".h") && text.lines().any(|l| ONLY_CPP.iter().any(|w| l.trim_start().starts_with(w)))
}

/// Bundlers and minifiers put whole programs on a few lines.
fn is_minified(path: &str, text: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path);
    let script = [".js", ".mjs", ".cjs"].iter().any(|e| name.ends_with(e));
    script && (name.contains(".min.") || (text.len() > 5_000 && text.len() / text.lines().count().max(1) > 300))
}

fn analyze_file(
    file: SourceFile,
    cache: Option<&Cache>,
    salt: &blake3::Hash,
    rules: &RuleSet,
    config: &Config,
    skip_generated: bool,
) -> Outcome {
    let SourceFile { path, language, origin } = file;
    let (text, lossy) = match read(&origin) {
        Ok(read) => read,
        Err(message) => return Outcome::Failed { path, kind: DiagnosticKind::Skipped, message },
    };
    if skip_generated && is_generated(&text) {
        return Outcome::Failed { path, kind: DiagnosticKind::Skipped, message: "marked as generated code".into() };
    }
    if skip_generated && is_minified(&path, &text) {
        return Outcome::Failed { path, kind: DiagnosticKind::Skipped, message: "minified code".into() };
    }
    let language = if language == Language::C && is_cpp_header(&path, &text) { Language::Cpp } else { language };
    let hash = blake3::hash(text.as_bytes());
    let mut hasher = blake3::Hasher::new();
    hasher
        .update(salt.as_bytes())
        .update(language.id().as_bytes())
        .update(&[0])
        .update(path.as_bytes())
        .update(&[0])
        .update(hash.as_bytes());
    let key: cache::Key = hasher.finalize().into();
    let warning = lossy.then(|| "not valid UTF-8; invalid bytes were replaced".to_string());

    let stored =
        cache.and_then(|c| c.get(&path, &key)).and_then(|bytes| postcard::from_bytes::<FileAnalysis>(bytes).ok());
    if let Some(result) = stored {
        return Outcome::Done {
            analyzed: Box::new(Analyzed { path, language, origin, hash, result }),
            key,
            cached: true,
            warning,
        };
    }
    // One file that trips a defect in the engine must not cost the results of all others.
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        file::analyze(&path, language, &text, rules, &config.thresholds)
    }));
    match result {
        Ok(result) => Outcome::Done {
            analyzed: Box::new(Analyzed { path, language, origin, hash, result }),
            key,
            cached: false,
            warning,
        },
        Err(panic) => {
            let reason = panic
                .downcast_ref::<String>()
                .map(String::as_str)
                .or(panic.downcast_ref::<&str>().copied())
                .unwrap_or("unknown");
            Outcome::Failed { path, kind: DiagnosticKind::Failure, message: format!("internal error: {reason}") }
        }
    }
}

/// Position of a finding before it is resolved.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct Spot {
    file: u32,
    span: Span,
}
