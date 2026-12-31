//! Result of an analysis. The JSON form of [`Report`] is the interchange format for the CLI,
//! the API and baselines; `schema_version` changes when it becomes incompatible.

use codeforge_core::config::GateConfig;
use codeforge_core::{Assessment, Category, Confidence, Domain, Finding, Language, Severity, Suppression};
use codeforge_dependencies::Dependency;
use codeforge_semantic::DependencyGraph;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub const REPORT_SCHEMA: u32 = 1;
/// Assumed cost of writing one line, used to relate remediation effort to code size.
pub const MINUTES_PER_LINE: u32 = 30;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Report {
    pub schema_version: u32,
    pub tool: Tool,
    pub project: Project,
    pub analysis: AnalysisInfo,
    pub summary: Summary,
    pub ratings: Ratings,
    pub gate: Gate,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comparison: Option<Comparison>,
    /// Open and suppressed findings, sorted by location.
    pub findings: Vec<Finding>,
    pub files: Vec<FileReport>,
    /// Functions with the highest complexity, most complex first.
    pub complex_functions: Vec<FunctionReport>,
    pub dependency_graph: DependencyGraph,
    pub dependencies: Vec<Dependency>,
    /// Whatever limits the completeness of this report.
    pub diagnostics: Vec<Diagnostic>,
    /// Text of the analysed files with secrets blanked out. Only on request, see
    /// [`Options::keep_sources`](crate::Options::keep_sources).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sources: Vec<SourceText>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SourceText {
    pub path: String,
    pub text: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Tool {
    pub name: String,
    pub version: String,
    /// Rule packs with their versions.
    pub rule_packs: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Project {
    pub name: String,
    pub languages: Vec<LanguageStats>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LanguageStats {
    pub language: Language,
    pub files: u32,
    pub code_lines: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnalysisInfo {
    /// RFC 3339, UTC.
    pub started_at: String,
    pub duration_ms: u64,
    pub files_analyzed: u32,
    /// Files whose results came from the cache.
    pub files_cached: u32,
    /// Files whose analysis was abandoned. The report is incomplete when this is not 0.
    pub files_failed: u32,
    /// Whether dependencies were checked for known vulnerabilities.
    pub dependencies_audited: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Summary {
    pub files: u32,
    pub lines: u32,
    pub code_lines: u32,
    pub comment_lines: u32,
    pub functions: u32,
    pub findings: u32,
    pub suppressed: u32,
    pub by_severity: BTreeMap<Severity, u32>,
    pub by_domain: BTreeMap<Domain, u32>,
    pub by_category: BTreeMap<Category, u32>,
    pub by_assessment: BTreeMap<Assessment, u32>,
    /// Estimated effort to resolve all open maintainability findings.
    pub debt_minutes: u32,
    pub debt_ratio_percent: f64,
    pub complexity: ComplexityStats,
    pub duplicated_lines: u32,
    pub duplication_percent: f64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ComplexityStats {
    pub cyclomatic_total: u32,
    pub cyclomatic_average: f64,
    pub cyclomatic_max: u32,
    pub cognitive_total: u32,
    pub cognitive_max: u32,
    /// Number of functions per range of cyclomatic complexity.
    pub distribution: Vec<ComplexityBucket>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ComplexityBucket {
    pub from: u32,
    /// `None` for the open range at the end.
    pub to: Option<u32>,
    pub functions: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Rating {
    A,
    B,
    C,
    D,
    E,
}

impl std::fmt::Display for Rating {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ratings {
    /// `None` when no rule of the domain was active.
    pub security: Option<Rating>,
    pub reliability: Option<Rating>,
    pub maintainability: Option<Rating>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Gate {
    pub passed: bool,
    pub conditions: Vec<GateCondition>,
    /// Settings behind the conditions, needed to evaluate them again.
    #[serde(default)]
    pub settings: GateConfig,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GateCondition {
    pub description: String,
    pub actual: f64,
    /// Largest value that passes.
    pub limit: f64,
    pub passed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Comparison {
    /// Start of the analysis this one is compared with.
    pub baseline: String,
    /// The baseline was chosen by the user. Only then the gate may be limited to new findings;
    /// a comparison with the previous analysis would let every second run pass.
    #[serde(default)]
    pub chosen: bool,
    /// Fingerprints of open findings that the baseline does not contain.
    pub new: Vec<String>,
    /// Open findings of the baseline that are gone.
    pub fixed: Vec<Finding>,
    pub unchanged: u32,
    pub findings_change: i64,
    pub code_lines_change: i64,
    pub debt_minutes_change: i64,
    pub duplication_percent_change: f64,
    pub complexity_change: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileReport {
    pub path: String,
    pub language: Language,
    pub lines: u32,
    pub code_lines: u32,
    pub comment_lines: u32,
    pub functions: u32,
    pub cyclomatic: u32,
    pub cognitive: u32,
    pub duplicated_lines: u32,
    pub findings: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FunctionReport {
    pub name: String,
    pub path: String,
    pub line: u32,
    pub lines: u32,
    pub parameters: u32,
    pub cyclomatic: u32,
    pub cognitive: u32,
    pub nesting: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DiagnosticKind {
    /// Not analysed at all.
    Skipped,
    /// Analysed around damaged regions.
    SyntaxError,
    /// Decoded or processed with losses.
    Warning,
    /// The analysis of a file was abandoned.
    Failure,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Diagnostic {
    pub path: String,
    pub line: Option<u32>,
    pub kind: DiagnosticKind,
    pub message: String,
}

fn counts_for_rating(finding: &Finding) -> bool {
    finding.is_open() && finding.confidence >= Confidence::Medium
}

/// Security and reliability follow the most severe open finding. Maintainability compares the
/// remediation effort with the size of the code.
pub fn rate(findings: &[Finding], debt_ratio_percent: f64, covered: impl Fn(Domain) -> bool) -> Ratings {
    let worst = |domain: Domain| {
        let relevant = findings.iter().filter(|f| f.domain == domain && counts_for_rating(f));
        match relevant.map(|f| f.severity).max() {
            None | Some(Severity::Info) => Rating::A,
            Some(Severity::Low) => Rating::B,
            Some(Severity::Medium) => Rating::C,
            Some(Severity::High) => Rating::D,
            Some(Severity::Critical) => Rating::E,
        }
    };
    let maintainability = match debt_ratio_percent {
        r if r <= 5.0 => Rating::A,
        r if r <= 10.0 => Rating::B,
        r if r <= 20.0 => Rating::C,
        r if r <= 50.0 => Rating::D,
        _ => Rating::E,
    };
    Ratings {
        security: covered(Domain::Security).then(|| worst(Domain::Security)),
        reliability: covered(Domain::Reliability).then(|| worst(Domain::Reliability)),
        maintainability: covered(Domain::Maintainability).then_some(maintainability),
    }
}

pub fn evaluate_gate(
    config: &GateConfig,
    findings: &[Finding],
    duplication_percent: f64,
    failed: u32,
    comparison: Option<&Comparison>,
) -> Gate {
    let mut conditions = Vec::new();
    let new: Option<BTreeSet<&str>> =
        comparison.filter(|c| config.new_findings_only && c.chosen).map(|c| c.new.iter().map(String::as_str).collect());
    if let Some(threshold) = config.fail_on {
        let count = findings
            .iter()
            .filter(|f| f.is_open() && f.severity >= threshold && f.confidence >= config.min_confidence)
            .filter(|f| new.as_ref().is_none_or(|new| new.contains(f.fingerprint.as_str())))
            .count();
        let scope = if new.is_some() { "New findings" } else { "Open findings" };
        conditions.push(GateCondition {
            description: format!("{scope} of severity {threshold} or higher"),
            actual: count as f64,
            limit: 0.0,
            passed: count == 0,
        });
    }
    if let Some(limit) = config.max_duplication_percent {
        conditions.push(GateCondition {
            description: "Duplicated lines in percent".into(),
            actual: duplication_percent,
            limit,
            passed: duplication_percent <= limit,
        });
    }
    // A gate must not pass on code that nobody looked at.
    conditions.push(GateCondition {
        description: "Files that could not be analyzed".into(),
        actual: f64::from(failed),
        limit: 0.0,
        passed: failed == 0,
    });
    Gate { passed: conditions.iter().all(|c| c.passed), conditions, settings: config.clone() }
}

impl Summary {
    /// Counts findings and derives the figures that depend on them. Sizes must be set already.
    pub(crate) fn count(&mut self, findings: &[Finding]) {
        (self.findings, self.suppressed, self.debt_minutes) = (0, 0, 0);
        self.by_severity = Severity::ALL.iter().map(|s| (*s, 0)).collect();
        self.by_domain = Domain::ALL.iter().map(|d| (*d, 0)).collect();
        self.by_assessment = Assessment::ALL.iter().map(|a| (*a, 0)).collect();
        self.by_category.clear();
        for finding in findings {
            if !finding.is_open() {
                self.suppressed += 1;
                continue;
            }
            self.findings += 1;
            *self.by_severity.entry(finding.severity).or_default() += 1;
            *self.by_domain.entry(finding.domain).or_default() += 1;
            *self.by_category.entry(finding.category).or_default() += 1;
            *self.by_assessment.entry(finding.assessment).or_default() += 1;
            if finding.domain == Domain::Maintainability {
                self.debt_minutes += finding.effort_minutes;
            }
        }
        let cost = u64::from(self.code_lines) * u64::from(MINUTES_PER_LINE);
        self.debt_ratio_percent =
            if cost == 0 { 0.0 } else { round(f64::from(self.debt_minutes) * 100.0 / cost as f64) };
    }
}

/// Marks a finding that a person has reviewed and accepted.
pub const REVIEWED: &str = "review";

impl Report {
    /// Describes the changes since an earlier analysis, unless the user chose a baseline.
    pub fn compare_with_previous(&mut self, previous: &Report) {
        if !self.comparison.as_ref().is_some_and(|c| c.chosen) {
            let comparison = compare(previous, &self.summary, &self.findings);
            self.comparison = Some(Comparison { chosen: false, ..comparison });
        }
    }

    /// Applies decisions of reviewers, given as reason per fingerprint, and updates every figure
    /// that depends on open findings. Decisions that are no longer listed are taken back.
    pub fn apply_reviews(&mut self, reviews: &BTreeMap<String, String>) {
        for finding in &mut self.findings {
            if finding.suppression.as_ref().is_some_and(|s| s.kind == REVIEWED) {
                finding.suppression = None;
            }
            if let (None, Some(reason)) = (&finding.suppression, reviews.get(&finding.fingerprint)) {
                finding.suppression = Some(Suppression { kind: REVIEWED.into(), reason: reason.clone() });
            }
        }
        if let Some(comparison) = &mut self.comparison {
            let open: BTreeSet<&str> =
                self.findings.iter().filter(|f| f.is_open()).map(|f| f.fingerprint.as_str()).collect();
            comparison.new.retain(|f| open.contains(f.as_str()));
        }
        self.summary.count(&self.findings);
        let mut open: BTreeMap<&str, u32> = BTreeMap::new();
        self.findings.iter().filter(|f| f.is_open()).for_each(|f| *open.entry(&f.location.path).or_default() += 1);
        self.files.iter_mut().for_each(|f| f.findings = open.get(f.path.as_str()).copied().unwrap_or(0));
        let old = self.ratings;
        self.ratings = rate(&self.findings, self.summary.debt_ratio_percent, |domain| match domain {
            Domain::Security => old.security.is_some(),
            Domain::Reliability => old.reliability.is_some(),
            Domain::Maintainability => old.maintainability.is_some(),
        });
        self.gate = evaluate_gate(
            &self.gate.settings,
            &self.findings,
            self.summary.duplication_percent,
            self.analysis.files_failed,
            self.comparison.as_ref(),
        );
    }
}

pub fn compare(baseline: &Report, summary: &Summary, findings: &[Finding]) -> Comparison {
    let open = |findings: &[Finding]| {
        findings.iter().filter(|f| f.is_open()).map(|f| f.fingerprint.clone()).collect::<BTreeSet<_>>()
    };
    let (before, now) = (open(&baseline.findings), open(findings));
    // Findings that were suppressed since then are neither fixed nor new.
    let known: BTreeSet<&str> = findings.iter().map(|f| f.fingerprint.as_str()).collect();
    let change = |new: u32, old: u32| i64::from(new) - i64::from(old);
    Comparison {
        baseline: baseline.analysis.started_at.clone(),
        chosen: true,
        new: now.difference(&before).cloned().collect(),
        fixed: baseline
            .findings
            .iter()
            .filter(|f| f.is_open() && !known.contains(f.fingerprint.as_str()))
            .cloned()
            .collect(),
        unchanged: now.intersection(&before).count() as u32,
        findings_change: change(summary.findings, baseline.summary.findings),
        code_lines_change: change(summary.code_lines, baseline.summary.code_lines),
        debt_minutes_change: change(summary.debt_minutes, baseline.summary.debt_minutes),
        duplication_percent_change: round(summary.duplication_percent - baseline.summary.duplication_percent),
        complexity_change: change(summary.complexity.cyclomatic_total, baseline.summary.complexity.cyclomatic_total),
    }
}

pub fn round(value: f64) -> f64 {
    (value * 10.0).round() / 10.0
}
