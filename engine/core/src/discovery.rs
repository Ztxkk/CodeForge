//! Finds the source files and dependency manifests of a project.

use crate::{Config, ConfigError, Language};
use globset::{Glob, GlobSet, GlobSetBuilder};
use ignore::WalkBuilder;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// Directories and files that hold third-party or generated code.
pub const DEFAULT_EXCLUDES: &[&str] = &[
    "**/node_modules/**",
    "**/bower_components/**",
    "**/vendor/**",
    "**/third_party/**",
    "**/target/**",
    "**/build/**",
    "**/dist/**",
    "**/obj/**",
    "**/.venv/**",
    "**/venv/**",
    "**/site-packages/**",
    "**/__pycache__/**",
    "**/*.min.js",
    "**/*.bundle.js",
    "**/*.designer.cs",
    "**/*.g.cs",
    "**/*_pb2.py",
    "**/*.pb.go",
];

/// Files that name the dependencies of a project.
pub const MANIFESTS: &[&str] = &[
    "pom.xml",
    "build.gradle",
    "build.gradle.kts",
    "package.json",
    "package-lock.json",
    "requirements.txt",
    "poetry.lock",
    "Cargo.lock",
    "Cargo.toml",
    "go.mod",
    "composer.lock",
    "packages.lock.json",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredFile {
    pub absolute: PathBuf,
    /// Project-relative, `/`-separated.
    pub relative: String,
    pub language: Language,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkippedFile {
    pub path: String,
    pub reason: String,
}

#[derive(Debug, Default)]
pub struct Discovery {
    pub files: Vec<DiscoveredFile>,
    pub manifests: Vec<DiscoveredManifest>,
    pub skipped: Vec<SkippedFile>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredManifest {
    pub absolute: PathBuf,
    pub relative: String,
}

pub fn glob_set<S: AsRef<str>>(patterns: &[S]) -> Result<GlobSet, ConfigError> {
    let mut builder = GlobSetBuilder::new();
    for pattern in patterns {
        builder.add(Glob::new(pattern.as_ref()).map_err(|e| ConfigError::Invalid(e.to_string()))?);
    }
    builder.build().map_err(|e| ConfigError::Invalid(e.to_string()))
}

/// Files that hold tests rather than the program itself, in the conventions of all languages.
pub const TEST_PATHS: &[&str] =
    &["**/{test,tests,__tests__,testdata,fixtures,spec}/**", "**/*{.test,.spec,_test,Test,Tests}.*", "**/test_*"];

/// Walks `root`, which may be a directory or a single file. The result is sorted, so the
/// analysis order never depends on the file system.
pub fn discover(root: &Path, config: &Config) -> Result<Discovery, ConfigError> {
    let mut found = Discovery::default();
    if root.is_file() {
        let relative = root.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        add(&mut found, root.to_path_buf(), relative, config);
        return Ok(found);
    }

    let user_excludes = glob_set(&config.analysis.exclude)?;
    let default_excludes = glob_set(if config.analysis.default_excludes { DEFAULT_EXCLUDES } else { &[] })?;
    let excluded = |path: &Path| {
        // Matching `dir/x` as well lets `dir/**` prune the directory without reading it.
        path.strip_prefix(root).is_ok_and(|rel| {
            let rel = normalize(rel);
            let probe = format!("{rel}/x");
            [&user_excludes, &default_excludes].iter().any(|set| set.is_match(&rel) || set.is_match(&probe))
        })
    };

    let respect = config.analysis.respect_gitignore;
    let walker = WalkBuilder::new(root)
        .hidden(true)
        .git_ignore(respect)
        .git_exclude(respect)
        .git_global(false)
        .ignore(respect)
        .require_git(false)
        .parents(false)
        .follow_links(false)
        .add_custom_ignore_filename(".codeforgeignore")
        .build();
    // `filter_entry` needs a 'static closure, so excluded directories are remembered instead.
    let mut pruned: Vec<PathBuf> = Vec::new();
    for entry in walker {
        let entry = match entry {
            Ok(entry) => entry,
            Err(error) => {
                found.skipped.push(SkippedFile { path: String::new(), reason: error.to_string() });
                continue;
            }
        };
        let path = entry.path();
        if pruned.last().is_some_and(|dir| path.starts_with(dir)) {
            continue;
        }
        let is_dir = entry.file_type().is_some_and(|t| t.is_dir());
        if path != root && excluded(path) {
            if is_dir {
                found.skipped.push(SkippedFile {
                    path: normalize(path.strip_prefix(root).unwrap_or(path)),
                    reason: "directory matches an exclude pattern".into(),
                });
                pruned.push(path.to_path_buf());
            }
            continue;
        }
        if entry.file_type().is_some_and(|t| t.is_file()) {
            let relative = normalize(path.strip_prefix(root).unwrap_or(path));
            add(&mut found, path.to_path_buf(), relative, config);
        }
    }

    found.files.sort_by(|a, b| a.relative.cmp(&b.relative));
    found.manifests.sort_by(|a, b| a.relative.cmp(&b.relative));
    found.skipped.sort_by(|a, b| a.path.cmp(&b.path));
    promote_cpp_headers(&mut found.files);
    let wanted = &config.analysis.languages;
    if !wanted.is_empty() {
        found.files.retain(|f| wanted.contains(&f.language));
    }
    Ok(found)
}

fn add(found: &mut Discovery, absolute: PathBuf, relative: String, config: &Config) {
    let name = absolute.file_name().and_then(|n| n.to_str()).unwrap_or("");
    let is_dotnet_project = name.to_ascii_lowercase().ends_with(".csproj");
    if MANIFESTS.contains(&name) || is_dotnet_project {
        found.manifests.push(DiscoveredManifest { absolute, relative });
        return;
    }
    let Some(language) = Language::from_path(&absolute) else { return };
    let limit = config.analysis.max_file_size_kb * 1024;
    match std::fs::metadata(&absolute) {
        Ok(meta) if meta.len() > limit => found.skipped.push(SkippedFile {
            path: relative,
            reason: format!("{} KB exceeds the {} KB limit", meta.len() / 1024, config.analysis.max_file_size_kb),
        }),
        Ok(_) => found.files.push(DiscoveredFile { absolute, relative, language }),
        Err(error) => found.skipped.push(SkippedFile { path: relative, reason: error.to_string() }),
    }
}

/// `.h` files are ambiguous. They count as C++ when the project has C++ sources and no C sources.
fn promote_cpp_headers(files: &mut [DiscoveredFile]) {
    let has_ext = |ext: &str| files.iter().any(|f| f.relative.to_ascii_lowercase().ends_with(ext));
    if files.iter().any(|f| f.language == Language::Cpp) && !has_ext(".c") {
        for file in files.iter_mut().filter(|f| f.relative.to_ascii_lowercase().ends_with(".h")) {
            file.language = Language::Cpp;
        }
    }
}

fn normalize(path: &Path) -> String {
    path.components().map(|c| c.as_os_str().to_string_lossy()).collect::<Vec<_>>().join("/")
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TempDir(PathBuf);
    impl TempDir {
        fn new(tag: &str, files: &[(&str, &str)]) -> TempDir {
            let dir = std::env::temp_dir().join(format!("codeforge-{tag}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            for (path, text) in files {
                let path = dir.join(path);
                std::fs::create_dir_all(path.parent().unwrap()).unwrap();
                std::fs::write(path, text).unwrap();
            }
            TempDir(dir)
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn names(d: &Discovery) -> Vec<&str> {
        d.files.iter().map(|f| f.relative.as_str()).collect()
    }

    #[test]
    fn finds_sources_sorted_and_applies_every_exclusion_mechanism() {
        let dir = TempDir::new(
            "discover",
            &[
                ("src/b.py", "x"),
                ("src/a.py", "x"),
                ("node_modules/m/i.js", "x"),
                ("gen/g.py", "x"),
                ("ignored/i.py", "x"),
                (".gitignore", "ignored/\n"),
                ("package.json", "{}"),
                ("README.md", "x"),
            ],
        );
        let mut config = Config::default();
        config.analysis.exclude = vec!["gen/**".into()];
        let found = discover(&dir.0, &config).unwrap();
        assert_eq!(names(&found), ["src/a.py", "src/b.py"]);
        assert_eq!(found.manifests[0].relative, "package.json");
        let skipped: Vec<_> = found.skipped.iter().map(|s| s.path.as_str()).collect();
        assert_eq!(skipped, ["gen", "node_modules"]);

        config.analysis.respect_gitignore = false;
        config.analysis.default_excludes = false;
        let found = discover(&dir.0, &config).unwrap();
        assert_eq!(names(&found), ["ignored/i.py", "node_modules/m/i.js", "src/a.py", "src/b.py"]);
    }

    #[test]
    fn oversized_files_are_reported_not_dropped() {
        let dir = TempDir::new("oversize", &[("big.py", &"x".repeat(3000))]);
        let mut config = Config::default();
        config.analysis.max_file_size_kb = 1;
        let found = discover(&dir.0, &config).unwrap();
        assert!(found.files.is_empty());
        assert_eq!(found.skipped[0].path, "big.py");
    }

    #[test]
    fn headers_follow_the_project_language() {
        let dir = TempDir::new("headers", &[("a.h", ""), ("a.cpp", "")]);
        let found = discover(&dir.0, &Config::default()).unwrap();
        assert!(found.files.iter().all(|f| f.language == Language::Cpp));
    }
}
