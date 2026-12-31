//! Serialized form of rule packs. Unknown keys are errors.

use codeforge_core::{Assessment, Category, Confidence, Domain, Language, Severity};
use codeforge_flow::taint::SourceKind;
use serde::{Deserialize, Serialize};

/// Version of the pack format. Packs state the version they were written for.
pub const SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RulePack {
    pub schema: u32,
    pub pack: PackInfo,
    /// Taint sources shared by all rules of all loaded packs.
    #[serde(default)]
    pub sources: Vec<SourceSet>,
    /// Functions whose result is safe for every taint rule.
    #[serde(default)]
    pub sanitizers: Vec<SanitizerSet>,
    #[serde(default)]
    pub rules: Vec<Rule>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackInfo {
    pub id: String,
    pub name: String,
    pub version: String,
    #[serde(default)]
    pub description: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceSet {
    /// Shown in findings, e.g. "HTTP request parameter".
    pub label: String,
    pub kind: SourceKind,
    pub languages: Vec<Language>,
    /// Calls that return tainted data.
    #[serde(default)]
    pub calls: Vec<String>,
    /// Calls that write tainted data into arguments.
    #[serde(default)]
    pub writes: Vec<OutputCall>,
    /// Variables, members or elements that hold tainted data.
    #[serde(default)]
    pub values: Vec<String>,
    /// Parameters carrying one of these annotations or attributes.
    #[serde(default)]
    pub parameter_annotations: Vec<String>,
    /// Parameters of one of these types.
    /// `Path<>` only matches the type with type arguments.
    #[serde(default)]
    pub parameter_types: Vec<String>,
    /// All parameters of functions carrying one of these annotations.
    #[serde(default)]
    pub function_annotations: Vec<String>,
    /// All parameters of functions with one of these names.
    #[serde(default)]
    pub function_names: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OutputCall {
    pub calls: Vec<String>,
    pub args: Vec<usize>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SanitizerSet {
    pub languages: Vec<Language>,
    pub calls: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub id: String,
    pub title: String,
    pub severity: Severity,
    pub confidence: Confidence,
    #[serde(default = "default_assessment")]
    pub assessment: Assessment,
    pub category: Category,
    #[serde(default)]
    pub cwe: Option<String>,
    pub languages: Vec<Language>,
    /// Explains the concrete occurrence. Placeholders: `{callee}`, `{name}`, `{match}`,
    /// `{value}`, `{source}`, `{sink}`.
    pub message: String,
    pub remediation: String,
    /// Estimated minutes to fix one occurrence.
    #[serde(default = "default_effort")]
    pub effort: u32,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub paths: PathFilter,
    /// The rule applies when any matcher matches.
    #[serde(rename = "match", with = "serde_yaml_ng::with::singleton_map_recursive")]
    pub matchers: Vec<Matcher>,
    #[serde(default)]
    pub tests: Vec<RuleTest>,
}

impl Rule {
    /// How occurrences are found, in words.
    pub fn detection(&self) -> String {
        let mut kinds: Vec<&str> = self
            .matchers
            .iter()
            .map(|m| match m {
                Matcher::Taint(_) => "data flow",
                Matcher::Call(_) => "calls",
                Matcher::Assign(_) => "assignments",
                Matcher::Credential(_) => "credential heuristics",
                Matcher::Function(_) => "declarations",
                Matcher::Regex(_) => "text pattern",
                Matcher::Query(_) => "syntax tree",
                Matcher::Native(_) => "engine check",
            })
            .collect();
        kinds.dedup();
        kinds.join(", ")
    }
}

/// Description of a rule for lists and services.
#[derive(Debug, Clone, Serialize)]
pub struct RuleInfo {
    pub id: String,
    pub title: String,
    pub severity: Severity,
    pub confidence: Confidence,
    pub assessment: Assessment,
    pub category: Category,
    pub domain: Domain,
    pub cwe: Option<String>,
    pub languages: Vec<Language>,
    pub message: String,
    pub remediation: String,
    pub detection: String,
    pub tags: Vec<String>,
    pub pack: String,
    pub enabled: bool,
    pub examples: Vec<RuleExample>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RuleExample {
    pub language: Language,
    /// Code that is reported.
    pub bad: Option<String>,
    /// Similar code that is not reported.
    pub good: Option<String>,
}

fn default_assessment() -> Assessment {
    Assessment::Potential
}

fn default_effort() -> u32 {
    15
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PathFilter {
    #[serde(default)]
    pub include: Vec<String>,
    #[serde(default)]
    pub exclude: Vec<String>,
}

/// Example code that `codeforge rules validate` runs against the rule.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleTest {
    pub language: Language,
    /// Must produce at least one finding of this rule.
    #[serde(default)]
    pub bad: Option<String>,
    /// Must not produce a finding of this rule.
    #[serde(default)]
    pub good: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Matcher {
    Taint(TaintMatcher),
    Call(CallMatcher),
    Assign(AssignMatcher),
    Credential(CredentialMatcher),
    Function(FunctionMatcher),
    Regex(RegexMatcher),
    /// Tree-sitter query. The node captured as `@match` is reported.
    Query(QueryMatcher),
    /// Check implemented in the engine. Only allowed in built-in packs.
    Native(String),
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaintMatcher {
    /// Source kinds that count. Local sources lower severity and confidence by one step.
    #[serde(default = "all_kinds")]
    pub sources: Vec<SourceKind>,
    pub sinks: Vec<SinkSpec>,
    /// Functions that make a value safe for this rule.
    #[serde(default)]
    pub sanitizers: Vec<String>,
}

fn all_kinds() -> Vec<SourceKind> {
    vec![SourceKind::Remote, SourceKind::Browser, SourceKind::Local]
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SinkSpec {
    /// Restricts the entry to some of the languages of the rule.
    #[serde(default)]
    pub languages: Vec<Language>,
    #[serde(default)]
    pub calls: Vec<String>,
    /// Dangerous argument positions of `calls`. Empty means every argument.
    #[serde(default)]
    pub args: Vec<usize>,
    /// Dangerous keyword arguments of `calls`.
    #[serde(default)]
    pub names: Vec<String>,
    /// The object the method is called on is dangerous.
    #[serde(default)]
    pub receiver: bool,
    /// Assignment targets.
    #[serde(default)]
    pub assign: Vec<String>,
    /// Further conditions on the call, e.g. that it uses a shell.
    #[serde(default)]
    pub when: Vec<ArgCondition>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CallMatcher {
    #[serde(default)]
    pub languages: Vec<Language>,
    pub callee: Vec<String>,
    /// All conditions must hold.
    #[serde(default)]
    pub args: Vec<ArgCondition>,
    /// The surrounding function or the assigned variable must have a name matching this.
    #[serde(default)]
    pub context: Option<String>,
}

/// Condition on one argument, selected by position or by name.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArgCondition {
    #[serde(default)]
    pub index: Option<usize>,
    #[serde(default)]
    pub name: Option<String>,
    /// The constant value matches this regular expression.
    #[serde(default)]
    pub matches: Option<String>,
    /// The argument is (`true`) or is not (`false`) a compile-time constant.
    #[serde(default)]
    pub constant: Option<bool>,
    /// The argument is a string assembled from constant and variable parts.
    #[serde(default)]
    pub assembled: Option<bool>,
    /// The argument is a variable declared with one of these types, given without package.
    #[serde(default, rename = "type")]
    pub types: Vec<String>,
    /// The argument is absent.
    #[serde(default)]
    pub missing: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AssignMatcher {
    #[serde(default)]
    pub languages: Vec<Language>,
    /// Path patterns of the assigned variable, member or map key.
    pub target: Vec<String>,
    #[serde(default)]
    pub matches: Option<String>,
    #[serde(default)]
    pub constant: Option<bool>,
}

/// String constants stored under, compared with, or passed as something named like a secret.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CredentialMatcher {
    pub names: String,
    /// Names that look like a match but hold something harmless.
    #[serde(default)]
    pub except: Option<String>,
}

/// Functions selected by annotations and content.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FunctionMatcher {
    #[serde(default)]
    pub languages: Vec<Language>,
    /// Carries one of these annotations.
    pub annotated: Vec<String>,
    /// Neither the function nor its class carries one of these.
    #[serde(default)]
    pub lacks: Vec<String>,
    /// Another function or class of the file does carry one of `lacks`. Limits the rule to
    /// code bases that use the mechanism at all.
    #[serde(default)]
    pub used_elsewhere: bool,
    /// No call to any of these.
    #[serde(default)]
    pub lacks_calls: Vec<String>,
    /// Has a parameter with one of these annotations...
    #[serde(default)]
    pub parameter_annotated: Vec<String>,
    /// ...but without any of these.
    #[serde(default)]
    pub parameter_lacks: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RegexTarget {
    /// Raw source lines.
    #[default]
    Line,
    /// Content of string literals.
    String,
    Comment,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegexMatcher {
    pub pattern: String,
    #[serde(default)]
    pub target: RegexTarget,
    /// The matched text is confidential and must not appear in reports.
    #[serde(default)]
    pub secret: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QueryMatcher {
    #[serde(default)]
    pub languages: Vec<Language>,
    pub query: String,
}
