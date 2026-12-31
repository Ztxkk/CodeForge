//! `codeforge.toml` model. Unknown keys are rejected so that typos never silently
//! disable a setting.

use crate::{Confidence, Language, Severity};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

pub const CONFIG_FILE: &str = "codeforge.toml";

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("cannot read {path}: {source}")]
    Read { path: PathBuf, source: std::io::Error },
    #[error("invalid configuration in {path}: {message}")]
    Parse { path: PathBuf, message: String },
    #[error("invalid configuration: {0}")]
    Invalid(String),
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub project: ProjectConfig,
    pub analysis: AnalysisConfig,
    pub thresholds: Thresholds,
    pub rules: RulesConfig,
    pub gate: GateConfig,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ProjectConfig {
    /// Defaults to the name of the scanned directory.
    pub name: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AnalysisConfig {
    /// Restrict the scan to these languages. Empty means all supported languages.
    pub languages: Vec<Language>,
    /// Extra glob patterns to exclude, relative to the project root.
    pub exclude: Vec<String>,
    /// Skip dependency, build and minified files (`node_modules`, `target`, `*.min.js`, ...).
    pub default_excludes: bool,
    pub respect_gitignore: bool,
    /// Files larger than this are reported as skipped.
    pub max_file_size_kb: u64,
    /// Worker threads. 0 uses all available cores.
    pub threads: usize,
    pub cache: bool,
}

impl Default for AnalysisConfig {
    fn default() -> Self {
        AnalysisConfig {
            languages: Vec::new(),
            exclude: Vec::new(),
            default_excludes: true,
            respect_gitignore: true,
            max_file_size_kb: 1024,
            threads: 0,
            cache: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Thresholds {
    pub cyclomatic_complexity: u32,
    pub cognitive_complexity: u32,
    pub function_lines: u32,
    pub parameters: u32,
    pub nesting_depth: u32,
    pub file_lines: u32,
    pub type_methods: u32,
    /// Minimum length of a duplicated block, in tokens.
    pub duplicate_tokens: u32,
    /// Minimum length of a duplicated block, in lines.
    pub duplicate_lines: u32,
}

impl Default for Thresholds {
    fn default() -> Self {
        Thresholds {
            cyclomatic_complexity: 15,
            cognitive_complexity: 20,
            function_lines: 100,
            parameters: 7,
            nesting_depth: 5,
            file_lines: 1000,
            type_methods: 40,
            duplicate_tokens: 100,
            duplicate_lines: 10,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RulesConfig {
    /// Paths of additional YAML rule packs, relative to the configuration file.
    pub packs: Vec<PathBuf>,
    pub disabled: Vec<String>,
    /// Per-rule severity overrides.
    pub severity: BTreeMap<String, Severity>,
    pub exclude: Vec<RuleExclusion>,
}

/// Documents an accepted finding. A reason is mandatory.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleExclusion {
    /// Rule id, or `*` for every rule.
    pub rule: String,
    pub paths: Vec<String>,
    pub reason: String,
}

/// Quality gate: decides pass or fail, and therefore the CLI exit code.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct GateConfig {
    /// Fail when an open finding of at least this severity exists.
    pub fail_on: Option<Severity>,
    /// Findings below this confidence never fail the gate.
    pub min_confidence: Confidence,
    /// Fail when the duplicated-line density exceeds this percentage.
    pub max_duplication_percent: Option<f64>,
    /// Only consider findings that are absent from the baseline, if one is supplied.
    pub new_findings_only: bool,
}

impl Default for GateConfig {
    fn default() -> Self {
        GateConfig {
            fail_on: Some(Severity::High),
            min_confidence: Confidence::Medium,
            max_duplication_percent: None,
            new_findings_only: false,
        }
    }
}

impl Config {
    pub fn from_toml(text: &str, path: &Path) -> Result<Config, ConfigError> {
        let mut config: Config = toml::from_str(text)
            .map_err(|e| ConfigError::Parse { path: path.to_path_buf(), message: e.to_string().trim().to_string() })?;
        config.validate()?;
        if let Some(base) = path.parent() {
            for pack in &mut config.rules.packs {
                *pack = base.join(&*pack);
            }
        }
        Ok(config)
    }

    pub fn load(path: &Path) -> Result<Config, ConfigError> {
        let text =
            std::fs::read_to_string(path).map_err(|source| ConfigError::Read { path: path.to_path_buf(), source })?;
        Config::from_toml(&text, path)
    }

    /// Loads `codeforge.toml` from the project root, or the defaults when there is none.
    pub fn discover(root: &Path) -> Result<Config, ConfigError> {
        let dir = if root.is_file() { root.parent().unwrap_or(root) } else { root };
        let path = dir.join(CONFIG_FILE);
        if path.is_file() { Config::load(&path) } else { Ok(Config::default()) }
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        let invalid = |m: String| Err(ConfigError::Invalid(m));
        let t = &self.thresholds;
        if t.duplicate_tokens < 20 {
            return invalid("thresholds.duplicate_tokens must be at least 20".into());
        }
        for (name, value) in [
            ("cyclomatic_complexity", t.cyclomatic_complexity),
            ("cognitive_complexity", t.cognitive_complexity),
            ("function_lines", t.function_lines),
            ("nesting_depth", t.nesting_depth),
            ("file_lines", t.file_lines),
            ("duplicate_lines", t.duplicate_lines),
        ] {
            if value == 0 {
                return invalid(format!("thresholds.{name} must be greater than 0"));
            }
        }
        for exclusion in &self.rules.exclude {
            if exclusion.reason.trim().is_empty() {
                return invalid(format!("rules.exclude entry for `{}` needs a non-empty reason", exclusion.rule));
            }
        }
        let patterns = self.analysis.exclude.iter().chain(self.rules.exclude.iter().flat_map(|e| &e.paths));
        for pattern in patterns {
            globset::Glob::new(pattern).map_err(|e| ConfigError::Invalid(e.to_string()))?;
        }
        Ok(())
    }

    /// Commented template written by `codeforge config init`.
    pub fn template() -> &'static str {
        include_str!("codeforge.template.toml")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn template_parses_to_the_defaults() {
        let parsed = Config::from_toml(Config::template(), Path::new("codeforge.toml")).unwrap();
        assert_eq!(parsed, Config::default());
    }

    #[test]
    fn rejects_unknown_keys_and_undocumented_exclusions() {
        let err = Config::from_toml("[analysis]\nexcludes = []\n", Path::new("c.toml")).unwrap_err();
        assert!(err.to_string().contains("excludes"), "{err}");
        let text = "[[rules.exclude]]\nrule = \"X\"\npaths = [\"a/**\"]\nreason = \" \"\n";
        assert!(Config::from_toml(text, Path::new("c.toml")).is_err());
    }

    #[test]
    fn rule_packs_resolve_relative_to_the_config_file() {
        let config = Config::from_toml("[rules]\npacks = [\"r.yaml\"]\n", Path::new("proj/codeforge.toml")).unwrap();
        assert_eq!(config.rules.packs, vec![PathBuf::from("proj").join("r.yaml")]);
    }
}
