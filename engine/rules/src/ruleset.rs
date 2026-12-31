//! Loading, validation and compilation of rule packs.

use crate::matching::Arguments;
use crate::model::*;
use crate::pattern::{PathPattern, PatternIndex};
use codeforge_core::{Config, Domain, Language, Name};
use codeforge_flow::taint::{self, CallView, RuleMask, SAFE_FOR_ALL, SinkHit, SourceHit, SourceKind, TaintModel};
use codeforge_ir::{Function, Param, base_type_name};
use globset::GlobSet;
use regex::Regex;
use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

const BUILTIN_PACKS: &[(&str, &str)] = &[
    ("sources.yaml", include_str!("../packs/sources.yaml")),
    ("security.yaml", include_str!("../packs/security.yaml")),
    ("reliability.yaml", include_str!("../packs/reliability.yaml")),
    ("maintainability.yaml", include_str!("../packs/maintainability.yaml")),
];

#[derive(Debug, Clone, thiserror::Error, PartialEq, Eq)]
#[error("{origin}: {}{message}", rule.as_ref().map(|r| format!("rule `{r}`: ")).unwrap_or_default())]
pub struct RuleError {
    /// File name of the pack.
    pub origin: String,
    pub rule: Option<String>,
    pub message: String,
}

/// Tables a language needs during analysis.
#[derive(Default)]
struct Tables {
    call_sources: PatternIndex<(SourceKind, Name, Vec<usize>)>,
    value_sources: PatternIndex<(SourceKind, Name)>,
    parameters: Vec<ParameterSource>,
    sinks: PatternIndex<(SinkHit, Arc<Conditions>)>,
    assign_sinks: PatternIndex<u16>,
    sanitizers: PatternIndex<RuleMask>,
    calls: PatternIndex<(usize, usize)>,
}

/// Conditions with their compiled expressions.
type Conditions = Vec<(ArgCondition, Option<Regex>)>;

struct ParameterSource {
    kind: SourceKind,
    label: Name,
    set: SourceSet,
}

pub(crate) struct Compiled {
    pub matcher: Matcher,
    pub regex: Option<Regex>,
    /// Compiled expressions of argument conditions, in order.
    pub arg_regexes: Vec<Option<Regex>>,
    pub context: Option<Regex>,
    pub targets: Vec<PathPattern>,
    pub queries: HashMap<Language, LazyQuery>,
}

/// Query of a built-in pack, compiled at its first use. Large grammars need up to 50 ms for that,
/// which every scan would pay. Queries of other packs are compiled at once, to report mistakes.
pub(crate) struct LazyQuery {
    language: Language,
    text: String,
    compiled: OnceLock<tree_sitter::Query>,
}

impl LazyQuery {
    pub fn get(&self) -> &tree_sitter::Query {
        self.compiled.get_or_init(|| {
            compile_query(self.language, &self.text).expect("a test compiles the queries of all built-in packs")
        })
    }
}

fn compile_query(language: Language, text: &str) -> Result<tree_sitter::Query, String> {
    let grammar = codeforge_languages::frontend(language).grammar("");
    let query = tree_sitter::Query::new(&grammar, text).map_err(|e| format!("invalid query for {language}: {e}"))?;
    // Tree-sitter accepts a condition outside of the pattern and ignores it.
    if (0..query.pattern_count()).any(|i| text[query.start_byte_for_pattern(i)..].starts_with("(#")) {
        return Err("a condition such as `(#eq? ...)` must be inside the parentheses of its pattern".into());
    }
    if query.capture_index_for_name("match").is_none() {
        return Err("a query must capture the reported node as `@match`".into());
    }
    Ok(query)
}

pub struct RuleSet {
    pub packs: Vec<PackInfo>,
    pub rules: Vec<Rule>,
    /// Rule position to position in `packs`.
    pub pack_of: Vec<usize>,
    pub(crate) compiled: Vec<Vec<Compiled>>,
    pub(crate) path_filters: Vec<Option<(GlobSet, GlobSet)>>,
    tables: HashMap<Language, Tables>,
    /// Bit in the taint mask to rule position.
    taint_rules: Vec<usize>,
    enabled: Vec<bool>,
    fingerprint: String,
}

/// Taint model of one language.
pub struct LanguageModel<'r> {
    tables: Option<&'r Tables>,
}

impl RuleSet {
    /// The built-in packs with default settings.
    pub fn builtin() -> RuleSet {
        RuleSet::load(&Config::default()).unwrap_or_else(|errors| {
            let text: Vec<_> = errors.iter().map(RuleError::to_string).collect();
            panic!("built-in rule packs are invalid:\n{}", text.join("\n"))
        })
    }

    pub fn describe(&self, position: usize) -> RuleInfo {
        let rule = &self.rules[position];
        let example = |t: &RuleTest| RuleExample { language: t.language, bad: t.bad.clone(), good: t.good.clone() };
        RuleInfo {
            id: rule.id.clone(),
            title: rule.title.clone(),
            severity: rule.severity,
            confidence: rule.confidence,
            assessment: rule.assessment,
            category: rule.category,
            domain: rule.category.domain(),
            cwe: rule.cwe.clone(),
            languages: rule.languages.clone(),
            message: fill(&rule.message, |_| "…"),
            remediation: rule.remediation.clone(),
            detection: rule.detection(),
            tags: rule.tags.clone(),
            pack: self.packs[self.pack_of[position]].id.clone(),
            enabled: self.is_enabled(position),
            examples: rule.tests.iter().map(example).collect(),
        }
    }

    /// Built-in packs plus the packs of the configuration, with its overrides applied.
    pub fn load(config: &Config) -> Result<RuleSet, Vec<RuleError>> {
        RuleSet::load_with(config, &[])
    }

    /// Like [`RuleSet::load`], with further packs given as (name, YAML text).
    pub fn load_with(config: &Config, packs: &[(String, String)]) -> Result<RuleSet, Vec<RuleError>> {
        let mut sources: Vec<(String, String, bool)> =
            BUILTIN_PACKS.iter().map(|(name, text)| (name.to_string(), text.to_string(), true)).collect();
        sources.extend(packs.iter().map(|(name, text)| (name.clone(), text.clone(), false)));
        let mut errors = Vec::new();
        for path in &config.rules.packs {
            for file in pack_files(path) {
                match std::fs::read_to_string(&file) {
                    Ok(text) => sources.push((file.display().to_string(), text, false)),
                    Err(e) => errors.push(RuleError {
                        origin: file.display().to_string(),
                        rule: None,
                        message: format!("cannot read rule pack: {e}"),
                    }),
                }
            }
        }
        let mut set = RuleSet::compile(sources).map_err(|e| errors.iter().cloned().chain(e).collect::<Vec<_>>())?;
        let known: BTreeSet<&str> = set.rules.iter().map(|r| r.id.as_str()).collect();
        let exclusions = config.rules.exclude.iter().map(|e| &e.rule).filter(|r| *r != "*");
        for id in config.rules.disabled.iter().chain(config.rules.severity.keys()).chain(exclusions) {
            if !known.contains(id.as_str()) {
                let message = format!("configuration refers to unknown rule `{id}`");
                errors.push(RuleError { origin: "codeforge.toml".into(), rule: None, message });
            }
        }
        if !errors.is_empty() {
            return Err(errors);
        }
        for (i, rule) in set.rules.iter_mut().enumerate() {
            if let Some(severity) = config.rules.severity.get(&rule.id) {
                rule.severity = *severity;
            }
            set.enabled[i] = !config.rules.disabled.contains(&rule.id);
        }
        Ok(set)
    }

    /// Validates and compiles packs given as (name, YAML text, built-in).
    pub fn compile(sources: Vec<(String, String, bool)>) -> Result<RuleSet, Vec<RuleError>> {
        let mut errors = Vec::new();
        let mut set = RuleSet {
            packs: Vec::new(),
            rules: Vec::new(),
            pack_of: Vec::new(),
            compiled: Vec::new(),
            path_filters: Vec::new(),
            tables: HashMap::new(),
            taint_rules: Vec::new(),
            enabled: Vec::new(),
            fingerprint: String::new(),
        };
        let mut seen: HashMap<String, String> = HashMap::new();
        let mut text_of_all = String::new();
        for (origin, text, builtin) in &sources {
            text_of_all.push_str(text);
            let fail = |rule: Option<&str>, message: String| RuleError {
                origin: origin.clone(),
                rule: rule.map(str::to_string),
                message,
            };
            let pack: RulePack = match serde_yaml_ng::from_str(text) {
                Ok(pack) => pack,
                Err(e) => {
                    errors.push(fail(None, e.to_string()));
                    continue;
                }
            };
            if pack.schema != SCHEMA_VERSION {
                let message =
                    format!("unsupported schema version {} (this release reads {SCHEMA_VERSION})", pack.schema);
                errors.push(fail(None, message));
                continue;
            }
            let pack_index = set.packs.len();
            set.packs.push(pack.pack);
            for source in pack.sources {
                if let Err(message) = set.add_source(source) {
                    errors.push(fail(None, message));
                }
            }
            for sanitizer in pack.sanitizers {
                for language in &sanitizer.languages {
                    for call in &sanitizer.calls {
                        match PathPattern::parse(call) {
                            Ok(p) => set.tables.entry(*language).or_default().sanitizers.insert(p, SAFE_FOR_ALL),
                            Err(message) => errors.push(fail(None, message)),
                        }
                    }
                }
            }
            for rule in pack.rules {
                if let Some(first) = seen.get(&rule.id) {
                    errors.push(fail(Some(&rule.id), format!("duplicate rule id, already defined in {first}")));
                    continue;
                }
                seen.insert(rule.id.clone(), origin.clone());
                let id = rule.id.clone();
                errors.extend(set.add_rule(rule, pack_index, *builtin).into_iter().map(|m| fail(Some(&id), m)));
            }
        }
        set.enabled = vec![true; set.rules.len()];
        set.fingerprint = text_of_all;
        if errors.is_empty() { Ok(set) } else { Err(errors) }
    }

    fn add_source(&mut self, source: SourceSet) -> Result<(), String> {
        let label: Name = source.label.as_str().into();
        for language in &source.languages {
            let tables = self.tables.entry(*language).or_default();
            for call in &source.calls {
                tables.call_sources.insert(PathPattern::parse(call)?, (source.kind, label.clone(), Vec::new()));
            }
            for output in &source.writes {
                for call in &output.calls {
                    let value = (source.kind, label.clone(), output.args.clone());
                    tables.call_sources.insert(PathPattern::parse(call)?, value);
                }
            }
            for value in &source.values {
                tables.value_sources.insert(PathPattern::parse(value)?, (source.kind, label.clone()));
            }
            tables.parameters.push(ParameterSource { kind: source.kind, label: label.clone(), set: source.clone() });
        }
        Ok(())
    }

    /// Returns all problems of the rule instead of stopping at the first one.
    fn add_rule(&mut self, rule: Rule, pack: usize, builtin: bool) -> Vec<String> {
        let mut errors = Vec::new();
        let valid_id =
            rule.id.len() >= 3 && rule.id.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'));
        if !valid_id {
            errors.push("the id must have at least 3 characters out of A-Z, a-z, 0-9, `-`, `_` and `.`".into());
        }
        if !builtin && rule.id.starts_with("CF-") {
            errors.push("the prefix `CF-` is reserved for built-in rules".into());
        }
        for (field, text) in [("title", &rule.title), ("message", &rule.message), ("remediation", &rule.remediation)] {
            if text.trim().is_empty() {
                errors.push(format!("`{field}` must not be empty"));
            }
        }
        if rule.languages.is_empty() {
            errors.push("`languages` must name at least one language".into());
        }
        if rule.matchers.is_empty() {
            errors.push("`match` must contain at least one matcher".into());
        }
        if let Some(cwe) = &rule.cwe
            && !cwe.strip_prefix("CWE-").is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
        {
            errors.push(format!("`cwe` must look like CWE-89, not `{cwe}`"));
        }

        let position = self.rules.len();
        let mut compiled = Vec::new();
        for (m, matcher) in rule.matchers.iter().enumerate() {
            match self.compile_matcher(&rule, position, m, matcher, builtin) {
                Ok(c) => compiled.push(c),
                Err(e) => errors.extend(e),
            }
        }
        let filter = if rule.paths.include.is_empty() && rule.paths.exclude.is_empty() {
            None
        } else {
            let globs = codeforge_core::discovery::glob_set(&rule.paths.include)
                .and_then(|i| codeforge_core::discovery::glob_set(&rule.paths.exclude).map(|e| (i, e)));
            globs.map_err(|e| errors.push(e.to_string())).ok()
        };
        self.path_filters.push(filter);
        self.compiled.push(compiled);
        self.pack_of.push(pack);
        self.rules.push(rule);
        errors
    }

    fn compile_matcher(
        &mut self,
        rule: &Rule,
        position: usize,
        index: usize,
        matcher: &Matcher,
        builtin: bool,
    ) -> Result<Compiled, Vec<String>> {
        let mut errors = Vec::new();
        let mut out = Compiled {
            matcher: matcher.clone(),
            regex: None,
            arg_regexes: Vec::new(),
            context: None,
            targets: Vec::new(),
            queries: HashMap::new(),
        };
        let regex = |text: &str| Regex::new(text).map_err(|e| format!("invalid regular expression: {e}"));
        let languages = |own: &[Language]| if own.is_empty() { rule.languages.clone() } else { own.to_vec() };
        let foreign = |own: &[Language]| -> Vec<String> {
            let foreign = own.iter().filter(|l| !rule.languages.contains(l));
            foreign.map(|l| format!("matcher language `{l}` is missing from the `languages` of the rule")).collect()
        };
        match matcher {
            Matcher::Taint(t) => {
                if t.sinks.is_empty() {
                    errors.push("a taint matcher needs at least one sink".into());
                }
                let bit = self.taint_rules.len();
                if bit >= taint::MAX_TAINT_RULES {
                    return Err(vec![format!("too many taint matchers (limit: {})", taint::MAX_TAINT_RULES)]);
                }
                self.taint_rules.push(position);
                for sink in &t.sinks {
                    errors.extend(foreign(&sink.languages));
                }
                for sink in &t.sinks {
                    if sink.calls.is_empty() && sink.assign.is_empty() {
                        errors.push("a sink needs `calls` or `assign`".into());
                    }
                    let hit = SinkHit {
                        rule: bit as u16,
                        arguments: sink.args.clone(),
                        names: sink.names.iter().map(|n| n.as_str().into()).collect(),
                        receiver: sink.receiver,
                    };
                    let mut conditions = Vec::new();
                    for condition in &sink.when {
                        match condition.matches.as_deref().map(regex).transpose() {
                            Ok(r) => conditions.push((condition.clone(), r)),
                            Err(e) => errors.push(e),
                        }
                    }
                    let conditions = Arc::new(conditions);
                    for language in languages(&sink.languages) {
                        let tables = self.tables.entry(language).or_default();
                        for call in &sink.calls {
                            match PathPattern::parse(call) {
                                Ok(p) => tables.sinks.insert(p, (hit.clone(), conditions.clone())),
                                Err(e) => errors.push(e),
                            }
                        }
                        for target in &sink.assign {
                            match PathPattern::parse(target) {
                                Ok(p) => tables.assign_sinks.insert(p, bit as u16),
                                Err(e) => errors.push(e),
                            }
                        }
                    }
                }
                for call in &t.sanitizers {
                    for language in &rule.languages {
                        match PathPattern::parse(call) {
                            Ok(p) => self.tables.entry(*language).or_default().sanitizers.insert(p, 1 << bit),
                            Err(e) => errors.push(e),
                        }
                    }
                }
            }
            Matcher::Call(c) => {
                errors.extend(foreign(&c.languages));
                if c.callee.is_empty() {
                    errors.push("`call.callee` must not be empty".into());
                }
                for language in languages(&c.languages) {
                    for callee in &c.callee {
                        match PathPattern::parse(callee) {
                            Ok(p) => self.tables.entry(language).or_default().calls.insert(p, (position, index)),
                            Err(e) => errors.push(e),
                        }
                    }
                }
                for arg in &c.args {
                    if arg.index.is_none() && arg.name.is_none() {
                        errors.push("an argument condition needs `index` or `name`".into());
                    }
                    match arg.matches.as_deref().map(regex).transpose() {
                        Ok(r) => out.arg_regexes.push(r),
                        Err(e) => errors.push(e),
                    }
                }
                out.context = c.context.as_deref().map(regex).transpose().map_err(|e| errors.push(e)).ok().flatten();
            }
            Matcher::Assign(a) => {
                errors.extend(foreign(&a.languages));
                for target in &a.target {
                    match PathPattern::parse(target) {
                        Ok(p) => out.targets.push(p),
                        Err(e) => errors.push(e),
                    }
                }
                out.regex = a.matches.as_deref().map(regex).transpose().map_err(|e| errors.push(e)).ok().flatten();
            }
            Matcher::Credential(c) => {
                out.regex = regex(&c.names).map_err(|e| errors.push(e)).ok();
                out.context = c.except.as_deref().map(regex).transpose().map_err(|e| errors.push(e)).ok().flatten();
            }
            Matcher::Function(f) => {
                errors.extend(foreign(&f.languages));
                for call in &f.lacks_calls {
                    match PathPattern::parse(call) {
                        Ok(p) => out.targets.push(p),
                        Err(e) => errors.push(e),
                    }
                }
            }
            Matcher::Regex(r) => out.regex = regex(&r.pattern).map_err(|e| errors.push(e)).ok(),
            Matcher::Query(q) => {
                errors.extend(foreign(&q.languages));
                for language in languages(&q.languages) {
                    let mut lazy = LazyQuery { language, text: q.query.clone(), compiled: OnceLock::new() };
                    if !builtin {
                        match compile_query(language, &q.query) {
                            Ok(query) => lazy.compiled = query.into(),
                            Err(error) => {
                                errors.push(error);
                                continue;
                            }
                        }
                    }
                    out.queries.insert(language, lazy);
                }
            }
            Matcher::Native(name) => {
                if !builtin {
                    errors.push(format!("`native: {name}` is only available to built-in packs"));
                }
            }
        }
        if errors.is_empty() { Ok(out) } else { Err(errors) }
    }

    /// Turns off all rules outside of one domain.
    pub fn restrict_to(&mut self, domain: Domain) {
        for (enabled, rule) in self.enabled.iter_mut().zip(&self.rules) {
            *enabled &= rule.category.domain() == domain;
        }
    }

    /// Whether any active rule belongs to the domain.
    pub fn covers(&self, domain: Domain) -> bool {
        self.rules.iter().zip(&self.enabled).any(|(rule, enabled)| *enabled && rule.category.domain() == domain)
    }

    pub fn is_enabled(&self, rule: usize) -> bool {
        self.enabled[rule]
    }

    pub fn find(&self, id: &str) -> Option<&Rule> {
        self.rules.iter().find(|r| r.id == id)
    }

    /// Rule implemented by the engine under this name, if it is enabled.
    pub fn native(&self, name: &str) -> Option<usize> {
        let position =
            self.rules.iter().position(|r| r.matchers.iter().any(|m| matches!(m, Matcher::Native(n) if n == name)));
        position.filter(|p| self.enabled[*p])
    }

    /// Rule and matcher behind a bit of the taint mask.
    pub fn taint_rule(&self, bit: u16) -> (usize, &TaintMatcher) {
        let rule = self.taint_rules[bit as usize];
        let nth = self.taint_rules[..bit as usize].iter().filter(|r| **r == rule).count();
        let matchers = self.rules[rule].matchers.iter().filter_map(|m| match m {
            Matcher::Taint(t) => Some(t),
            _ => None,
        });
        (rule, matchers.into_iter().nth(nth).expect("bit was assigned to a taint matcher"))
    }

    /// Whether path filters and languages admit the rule for a file.
    pub fn applies_to(&self, rule: usize, path: &str, language: Language) -> bool {
        self.enabled[rule]
            && self.rules[rule].languages.contains(&language)
            && self.path_filters[rule].as_ref().is_none_or(|(include, exclude)| {
                (self.rules[rule].paths.include.is_empty() || include.is_match(path)) && !exclude.is_match(path)
            })
    }

    pub(crate) fn call_rules<'s>(
        &'s self,
        language: Language,
        raw: &'s str,
        canonical: &'s str,
    ) -> Vec<(usize, usize)> {
        self.tables.get(&language).map(|t| t.calls.find(raw, canonical).copied().collect()).unwrap_or_default()
    }

    pub fn model(&self, language: Language) -> LanguageModel<'_> {
        LanguageModel { tables: self.tables.get(&language) }
    }

    /// Text that identifies the loaded rules and their settings, for cache keys.
    pub fn fingerprint(&self) -> String {
        let severities: Vec<String> = self.rules.iter().map(|r| format!("{}={}", r.id, r.severity)).collect();
        format!("{}|{}|{:?}", self.fingerprint, severities.join(","), self.enabled)
    }

    /// Message of a rule with its placeholders filled in. Placeholders without a value vanish.
    pub fn message(&self, rule: usize, values: &[(&str, &str)]) -> String {
        fill(&self.rules[rule].message, |key| values.iter().find(|(k, _)| *k == key).map_or("", |(_, v)| v))
    }
}

fn fill<'a>(template: &str, value: impl Fn(&str) -> &'a str) -> String {
    let mut out = String::new();
    let mut rest = template;
    while let Some(start) = rest.find('{') {
        let Some(length) = rest[start..].find('}') else { break };
        out.push_str(&rest[..start]);
        out.push_str(value(&rest[start + 1..start + length]));
        rest = &rest[start + length + 1..];
    }
    out.push_str(rest);
    out
}

/// A pack path may be a file or a directory of `.yaml` files.
fn pack_files(path: &Path) -> Vec<PathBuf> {
    if !path.is_dir() {
        return vec![path.to_path_buf()];
    }
    let entries = std::fs::read_dir(path).into_iter().flatten().flatten().map(|e| e.path());
    let mut files: Vec<PathBuf> =
        entries.filter(|p| p.extension().is_some_and(|e| e == "yaml" || e == "yml")).collect();
    files.sort();
    files
}

/// `RequestParam` matches `@RequestParam` and `@org.x.RequestParam`; `app.route` needs both parts.
pub(crate) fn annotation_matches(pattern: &str, name: &str) -> bool {
    if let Some(suffix) = pattern.strip_prefix("*.") {
        return name.rsplit(['.', ':']).next() == Some(suffix) && name != suffix;
    }
    name == pattern || name.strip_suffix(pattern).is_some_and(|p| p.ends_with(['.', ':']))
}

impl TaintModel for LanguageModel<'_> {
    fn call_source(&self, call: &CallView) -> Option<SourceHit> {
        if is_user_defined(call) {
            return None;
        }
        let (kind, label, arguments) = self.tables?.call_sources.find(call.raw, call.canonical).next()?;
        Some(SourceHit { kind: *kind, label: label.clone(), arguments: arguments.clone() })
    }

    fn value_source(&self, raw: &str, canonical: &str) -> Option<(SourceKind, Name)> {
        self.tables?.value_sources.find(raw, canonical).next().cloned()
    }

    fn parameter_source(&self, function: &Function, param: &Param) -> Option<(SourceKind, Name)> {
        let carries = |list: &[String], annotations: &[codeforge_ir::Annotation]| {
            annotations.iter().any(|a| list.iter().any(|p| annotation_matches(p, &a.name)))
        };
        let found = self.tables?.parameters.iter().find(|s| {
            carries(&s.set.parameter_annotations, &param.annotations)
                || param.ty.as_ref().is_some_and(|t| {
                    let base = base_type_name(t);
                    s.set
                        .parameter_types
                        .iter()
                        .any(|p| p.strip_suffix("<>").map_or(p == base, |p| p == base && t.contains('<')))
                })
                || carries(&s.set.function_annotations, &function.annotations)
                || s.set.function_names.iter().any(|n| **n == *function.name)
        })?;
        Some((found.kind, found.label.clone()))
    }

    fn call_sinks(&self, call: &CallView) -> Vec<SinkHit> {
        if is_user_defined(call) {
            return Vec::new();
        }
        let mut out: Vec<SinkHit> = Vec::new();
        for (hit, conditions) in self.tables.into_iter().flat_map(|t| t.sinks.find(call.raw, call.canonical)) {
            let arguments = Arguments { context: call.context, function: call.function, args: call.args };
            if !out.contains(hit) && conditions.iter().all(|(c, r)| arguments.fulfil(c, r.as_ref()).is_some()) {
                out.push(hit.clone());
            }
        }
        out
    }

    fn assignment_sinks(&self, raw: &str, canonical: &str) -> Vec<u16> {
        self.tables.map(|t| t.assign_sinks.find(raw, canonical).copied().collect()).unwrap_or_default()
    }

    fn sanitizer(&self, call: &CallView) -> RuleMask {
        self.tables.into_iter().flat_map(|t| t.sanitizers.find(call.raw, call.canonical)).fold(0, |mask, m| mask | m)
    }
}

/// A function defined in the same file hides a library function of the same name.
pub(crate) fn is_user_defined(call: &CallView) -> bool {
    !call.raw.contains('.') && call.context.local_function(call.raw).is_some()
}

#[cfg(test)]
mod tests {
    use super::*;
    use codeforge_core::Severity;

    fn compile(yaml: &str) -> Result<RuleSet, Vec<RuleError>> {
        RuleSet::compile(vec![("user.yaml".into(), yaml.into(), false)])
    }

    fn rule(body: &str) -> String {
        format!(
            "schema: 1\npack: {{id: p, name: P, version: '1'}}\nrules:\n  - id: X-1\n    title: t\n    severity: low\n    confidence: low\n    \
             category: style\n    languages: [java]\n    message: m\n    remediation: r\n{body}"
        )
    }

    #[test]
    fn builtin_packs_are_valid() {
        let set = RuleSet::builtin();
        assert!(set.rules.len() > 60);
        assert!(set.rules.iter().all(|r| r.id.starts_with("CF-")));
    }

    #[test]
    fn reports_every_problem_with_its_rule() {
        let errors = compile(&rule(
            "    cwe: '89'\n    match:\n      - regex: {pattern: '('}\n      - native: unused-variable\n",
        ))
        .err()
        .unwrap();
        let text: Vec<String> = errors.iter().map(RuleError::to_string).collect();
        assert_eq!(errors.len(), 3, "{text:#?}");
        assert!(text.iter().all(|t| t.starts_with("user.yaml: rule `X-1`: ")));
        assert!(text.iter().any(|t| t.contains("CWE-89")) && text.iter().any(|t| t.contains("regular expression")));
    }

    #[test]
    fn queries_of_built_in_packs_compile() {
        let set = RuleSet::load(&Config::default()).unwrap();
        let queries = set.compiled.iter().flatten().flat_map(|c| c.queries.values());
        assert!(queries.map(LazyQuery::get).count() > 10);
    }

    #[test]
    fn rejects_unknown_keys_bad_queries_and_foreign_languages() {
        assert!(compile(&rule("    math: []\n")).is_err());
        let error = compile(&rule("    match: [{query: {query: '(nope) @match'}}]\n")).err().unwrap();
        assert!(error[0].message.contains("invalid query for java"), "{}", error[0]);
        let error = compile(&rule("    match: [{query: {query: '(identifier) @x'}}]\n")).err().unwrap();
        assert!(error[0].message.contains("@match"));
        let error = compile(&rule("    match: [{query: {query: '[(identifier)] @match (#eq? @match \"x\")'}}]\n"))
            .err()
            .unwrap();
        assert!(error[0].message.contains("inside the parentheses"));
        let error = compile(&rule("    match: [{call: {languages: [python], callee: [x]}}]\n")).err().unwrap();
        assert!(error[0].message.contains("missing from the `languages`"));
    }

    #[test]
    fn configuration_overrides_apply_and_unknown_rules_fail() {
        let mut config = Config::default();
        config.rules.disabled = vec!["CF-M0601".into()];
        config.rules.severity.insert("CF-S0101".into(), Severity::Low);
        let set = RuleSet::load(&config).unwrap();
        assert_eq!(set.find("CF-S0101").unwrap().severity, Severity::Low);
        let position = set.rules.iter().position(|r| r.id == "CF-M0601").unwrap();
        assert!(!set.is_enabled(position));
        assert_ne!(set.fingerprint(), RuleSet::builtin().fingerprint());
        config.rules.disabled = vec!["CF-NOPE".into()];
        assert!(RuleSet::load(&config).err().unwrap()[0].message.contains("CF-NOPE"));
    }
}
