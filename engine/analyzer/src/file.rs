//! Per-file stage: everything that can be decided by looking at one file.

use crate::identifiers::Identifiers;
use crate::metrics::{self, FunctionMetrics};
use crate::native::{self, FileInput, RawFinding};
use crate::suppress::{self, InlineSuppression};
use codeforge_core::config::Thresholds;
use codeforge_core::{Language, LineIndex, Span};
use codeforge_flow::Cfg;
use codeforge_flow::taint::{self, FunctionFacts};
use codeforge_languages::{Token, frontend};
use codeforge_rules::{MatchInput, RuleSet};
use codeforge_semantic::{Context, FileSymbols, file_symbols};
use serde::{Deserialize, Serialize};

/// What later stages need to know about a file. The syntax tree and the IR are dropped.
#[derive(Debug, Serialize, Deserialize)]
pub struct FileAnalysis {
    pub total_lines: u32,
    pub code_lines: u32,
    pub comment_lines: u32,
    pub functions: Vec<FunctionMetrics>,
    /// Without import statements, which are alike in many files.
    pub tokens: Vec<Token>,
    pub symbols: FileSymbols,
    pub facts: Vec<FunctionFacts>,
    pub findings: Vec<RawFinding>,
    /// Regions that must not appear in reports.
    pub secrets: Vec<Span>,
    pub suppressions: Vec<InlineSuppression>,
    pub incomplete_suppressions: Vec<u32>,
    pub syntax_errors: Vec<u32>,
}

pub fn analyze(path: &str, language: Language, source: &str, rules: &RuleSet, thresholds: &Thresholds) -> FileAnalysis {
    let tree = codeforge_languages::parse(language, path, source);
    let root = tree.root_node();
    let index = LineIndex::new(source);
    let lexical = codeforge_languages::lexical_info(root, source, &index);
    let mut module = codeforge_languages::lower(language, &tree, source);
    codeforge_semantic::resolve(&mut module);
    let context = Context::new(&module);
    let identifiers = Identifiers::collect(root, source);
    let metrics = metrics::functions(&module, &index);

    let matches = rules.match_file(&MatchInput { path, source, root, context: &context, comments: &lexical.comments });
    let mut secrets = Vec::new();
    let mut findings: Vec<RawFinding> = Vec::new();
    for found in matches {
        let values: Vec<(&str, &str)> = found.values.iter().map(|(k, v)| (*k, v.as_str())).collect();
        secrets.extend(found.secret);
        findings.push(RawFinding {
            rule: found.rule as u32,
            span: found.span,
            message: rules.message(found.rule, &values),
            confidence: found.confidence,
            evidence: Vec::new(),
            imported: None,
        });
    }

    let model = rules.model(language);
    let cfgs: Vec<Option<Cfg>> =
        module.functions.iter().map(|f| f.body.as_deref().map(|body| Cfg::build(body, language))).collect();
    let facts = cfgs
        .iter()
        .enumerate()
        .map(|(id, cfg)| cfg.as_ref().map(|cfg| taint::analyze(cfg, &context, &model, id as u32)).unwrap_or_default())
        .collect();
    if frontend(language).has_ir() {
        let input = FileInput {
            path,
            source,
            module: &module,
            context: &context,
            lexical: &lexical,
            identifiers: &identifiers,
            metrics: &metrics,
            thresholds,
            rules,
        };
        findings.extend(native::check(&input, &cfgs));
    }
    findings.sort_by(|a, b| (a.span, a.rule, &a.message).cmp(&(b.span, b.rule, &b.message)));
    findings.dedup_by(|a, b| a.rule == b.rule && a.span == b.span);

    let import_lines: Vec<(u32, u32)> =
        module.imports.iter().map(|i| (index.line(i.span.start), index.line(i.span.end))).collect();
    let outside = |identifiers: &Identifiers| -> Vec<String> {
        let inside = |offset: u32| module.imports.iter().any(|i| i.span.start <= offset && offset < i.span.end);
        identifiers.iter().filter(|(o, _)| !inside(*o)).map(|(_, name)| name.to_string()).collect()
    };
    let names = outside(&identifiers);
    let (suppressions, incomplete_suppressions) = suppress::parse(source, &index, &lexical.comments);
    FileAnalysis {
        total_lines: lexical.total_lines,
        code_lines: lexical.code_lines,
        comment_lines: lexical.comment_lines,
        functions: metrics,
        tokens: lexical
            .tokens
            .into_iter()
            .filter(|t| !import_lines.iter().any(|(s, e)| *s <= t.line && t.line <= *e))
            .collect(),
        symbols: file_symbols(&module, names.iter().map(String::as_str)),
        facts,
        findings,
        secrets,
        suppressions,
        incomplete_suppressions,
        syntax_errors: module.syntax_errors.iter().map(|s| index.line(s.start)).collect(),
    }
}
