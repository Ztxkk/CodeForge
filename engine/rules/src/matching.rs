//! Runs all matchers that work on a single file.

use crate::model::*;
use crate::pattern::{PathPattern, matches_call};
use crate::ruleset::{Compiled, RuleSet, annotation_matches, is_user_defined};
use codeforge_core::{Confidence, Name, Span};
use codeforge_flow::taint::CallView;
use codeforge_ir::*;
use codeforge_languages::Comment;
use codeforge_semantic::Context;
use std::collections::BTreeMap;
use tree_sitter::{Node, QueryCursor, StreamingIterator};

pub struct MatchInput<'a> {
    pub path: &'a str,
    pub source: &'a str,
    pub root: Node<'a>,
    pub context: &'a Context<'a>,
    pub comments: &'a [Comment],
}

#[derive(Debug, Clone, PartialEq)]
pub struct RuleMatch {
    /// Position in [`RuleSet::rules`].
    pub rule: usize,
    pub span: Span,
    /// Values for the placeholders of the message.
    pub values: BTreeMap<&'static str, String>,
    /// Overrides the confidence of the rule.
    pub confidence: Option<Confidence>,
    /// Region whose text must not appear in reports.
    pub secret: Option<Span>,
}

impl RuleMatch {
    fn new(rule: usize, span: Span) -> Self {
        RuleMatch { rule, span, values: BTreeMap::new(), confidence: None, secret: None }
    }

    fn with(mut self, key: &'static str, value: impl Into<String>) -> Self {
        self.values.insert(key, value.into());
        self
    }
}

impl RuleSet {
    /// All matches of `call`, `assign`, `credential`, `function`, `regex` and `query`
    /// matchers in one file, sorted and without duplicates.
    pub fn match_file(&self, input: &MatchInput) -> Vec<RuleMatch> {
        let mut out = Vec::new();
        let language = input.context.module.language;
        let active: Vec<usize> = (0..self.rules.len()).filter(|r| self.applies_to(*r, input.path, language)).collect();
        self.match_ir(input, &active, &mut out);
        for &rule in &active {
            for compiled in &self.compiled[rule] {
                match &compiled.matcher {
                    Matcher::Regex(m) => match_regex(rule, m, compiled, input, &mut out),
                    Matcher::Query(_) => match_query(rule, compiled, input, &mut out),
                    Matcher::Function(m) if admits(&m.languages, input) => {
                        match_function(rule, m, compiled, input, &mut out)
                    }
                    _ => {}
                }
            }
        }
        out.sort_by_key(|a| (a.span, a.rule));
        out.dedup_by(|a, b| a.span == b.span && a.rule == b.rule);
        out
    }

    fn match_ir(&self, input: &MatchInput, active: &[usize], out: &mut Vec<RuleMatch>) {
        let module = input.context.module;
        let mut assigns: Vec<(usize, &Compiled, &AssignMatcher)> = Vec::new();
        let mut credentials: Vec<(usize, &Compiled)> = Vec::new();
        for &rule in active {
            for compiled in &self.compiled[rule] {
                match &compiled.matcher {
                    Matcher::Assign(m) if admits(&m.languages, input) => assigns.push((rule, compiled, m)),
                    Matcher::Credential(_) => credentials.push((rule, compiled)),
                    _ => {}
                }
            }
        }
        let mut walker = Walker { set: self, input, active, assigns, credentials, out, function: 0, target: None };
        for (id, function) in module.functions.iter().enumerate() {
            walker.function = id as FunctionId;
            for default in function.params.iter() {
                if let (Some(value), Some(binding)) = (&default.default, default.bindings.first()) {
                    walker.stored(&binding.name, &binding.name, value, value.span);
                    walker.expr(value);
                }
            }
            if let Some(body) = &function.body {
                walker.stmts(body);
            }
        }
        walker.function = 0;
        for field in module.types.iter().flat_map(|t| &t.fields) {
            if let Some(init) = &field.init {
                walker.stored(&field.name, &field.name, init, field.span);
                walker.target = Some(field.name.clone());
                walker.expr(init);
                walker.target = None;
            }
        }
    }
}

fn admits(languages: &[codeforge_core::Language], input: &MatchInput) -> bool {
    languages.is_empty() || languages.contains(&input.context.module.language)
}

struct Walker<'w, 'a> {
    set: &'w RuleSet,
    input: &'w MatchInput<'a>,
    active: &'w [usize],
    assigns: Vec<(usize, &'w Compiled, &'w AssignMatcher)>,
    credentials: Vec<(usize, &'w Compiled)>,
    out: &'w mut Vec<RuleMatch>,
    function: FunctionId,
    /// Variable the current expression is stored in.
    target: Option<Name>,
}

impl Walker<'_, '_> {
    fn stmts(&mut self, stmts: &[Stmt]) {
        for stmt in stmts {
            if let StmtKind::Let { bindings, init: Some(init), .. } = &stmt.kind
                && let Some(binding) = bindings.first()
            {
                self.stored(&binding.name, &binding.name, init, stmt.span);
                self.target = Some(binding.name.clone());
                self.expr(init);
                self.target = None;
            } else {
                visit::own_exprs(stmt, &mut |e| self.expr(e));
            }
            for body in visit::bodies(stmt) {
                self.stmts(body);
            }
        }
    }

    fn expr(&mut self, expr: &Expr) {
        match &expr.kind {
            ExprKind::Call { callee, args } => {
                let raw = codeforge_semantic::normalize_path(&callee.path().unwrap_or_default());
                let canonical = self.input.context.callee_path(callee, self.function).unwrap_or_else(|| raw.clone());
                self.call(expr, &raw, &canonical, args);
            }
            ExprKind::New { ty, args } => {
                let raw = codeforge_semantic::normalize_path(&ty.replace(['<', '>'], ""));
                let canonical = self.input.context.type_path(ty);
                self.call(expr, &raw, &canonical, args);
            }
            ExprKind::Assign { target, value, op: None } => {
                if let Some(raw) = target.path() {
                    let canonical =
                        self.input.context.callee_path(target, self.function).unwrap_or_else(|| raw.clone());
                    self.stored(&raw, &canonical, value, expr.span);
                    let name = raw.rsplit('.').next().unwrap_or(&raw);
                    let outer = self.target.replace(name.into());
                    self.expr(value);
                    self.expr(target);
                    self.target = outer;
                    return;
                }
                // `config["password"] = "..."`
                if let ExprKind::Index { index, .. } = &target.kind
                    && let Some(key) = index.as_str()
                {
                    self.stored(key, key, value, expr.span);
                }
            }
            ExprKind::Map(entries) => {
                for (key, value) in entries {
                    if let Some(key) = key.as_str().or(key.as_name().map(|n| &**n)) {
                        self.stored(key, key, value, Span { start: value.span.start, end: value.span.end });
                    }
                }
            }
            ExprKind::Binary { op: BinaryOp::Eq | BinaryOp::Identical, left, right } => {
                for (name, value) in [(left, right), (right, left)] {
                    if let (Some(path), true) = (name.path(), value.is_literal()) {
                        self.credential(path.rsplit('.').next().unwrap_or(&path), value, expr.span, true);
                    }
                }
            }
            _ => {}
        }
        visit::children(expr, &mut |child| self.expr(child));
    }

    fn call(&mut self, expr: &Expr, raw: &str, canonical: &str, args: &[Arg]) {
        for arg in args {
            if let Some(name) = &arg.name {
                self.stored(name, name, &arg.value, arg.value.span);
            }
        }
        // `props.setProperty("password", "...")`, `env.put("SECRET", "...")`
        if let [key, value] = args
            && let Some(key) = key.value.as_str()
        {
            let name = raw.rsplit('.').next().unwrap_or(raw);
            if ["put", "set", "setProperty", "setAttribute", "define", "putenv", "add"].contains(&name) {
                self.credential(key, &value.value, expr.span, false);
            }
        }
        // `DriverManager.getConnection("jdbc:...", "user", "...")`
        if let [_, _, password] = args
            && canonical.ends_with("DriverManager.getConnection")
        {
            self.credential("password", &password.value, expr.span, false);
        }
        // `client.setPassword("...")`
        if let [only] = args
            && let Some(name) = raw.rsplit('.').next().and_then(|n| n.strip_prefix("set"))
        {
            self.credential(name, &only.value, expr.span, false);
        }

        let view = CallView { raw, canonical, args, function: self.function, context: self.input.context };
        let candidates = self.set.call_rules(self.input.context.module.language, raw, canonical);
        if candidates.is_empty() || is_user_defined(&view) {
            return;
        }
        for (rule, index) in candidates {
            if !self.active.contains(&rule) {
                continue;
            }
            let compiled = &self.set.compiled[rule][index];
            let Matcher::Call(matcher) = &compiled.matcher else { continue };
            if let Some(context) = &compiled.context {
                let function = &self.input.context.module.functions[self.function as usize].name;
                let in_target = self.target.as_ref().is_some_and(|t| context.is_match(t));
                if !in_target && !context.is_match(function) {
                    continue;
                }
            }
            let mut value = String::new();
            let arguments = Arguments { context: self.input.context, function: self.function, args };
            let all = matcher.args.iter().zip(&compiled.arg_regexes).all(|(condition, regex)| {
                let text = arguments.fulfil(condition, regex.as_ref());
                if let Some(text) = text.as_ref().filter(|t| !t.is_empty()) {
                    value.clone_from(text);
                }
                text.is_some()
            });
            if all {
                let display = if raw.is_empty() { canonical } else { raw };
                self.out.push(RuleMatch::new(rule, expr.span).with("callee", display).with("value", value));
            }
        }
    }

    /// A value is stored under a name: assignment, declaration, map entry or named argument.
    fn stored(&mut self, raw: &str, canonical: &str, value: &Expr, span: Span) {
        for (rule, compiled, matcher) in &self.assigns {
            if !compiled.targets.iter().any(|t| matches_call(t, raw, canonical) || t.matches(raw)) {
                continue;
            }
            let constant = self.input.context.constant(value, self.function);
            if matcher.constant.is_some_and(|wanted| wanted != constant.is_some()) {
                continue;
            }
            let text = match &constant {
                Some(Literal::Str(s) | Literal::Num(s) | Literal::Other(s)) => s.to_string(),
                Some(Literal::Bool(b)) => b.to_string(),
                Some(Literal::Null) => "null".into(),
                None => value.path().map(|p| codeforge_semantic::normalize_path(&p)).unwrap_or_default(),
            };
            if compiled.regex.as_ref().is_none_or(|r| r.is_match(&text)) {
                self.out.push(RuleMatch::new(*rule, span).with("name", raw).with("value", text));
            }
        }
        self.credential(raw.rsplit('.').next().unwrap_or(raw), value, span, false);
    }

    fn credential(&mut self, name: &str, value: &Expr, span: Span, compared: bool) {
        let Some(text) = value.as_str() else { return };
        for (rule, compiled) in &self.credentials {
            let is_secret_name = compiled.regex.as_ref().is_some_and(|r| r.is_match(name))
                && !compiled.context.as_ref().is_some_and(|r| r.is_match(name));
            if !is_secret_name {
                continue;
            }
            if let Some(confidence) = credential_confidence(name, text) {
                // Comparisons are often checks for a sentinel value.
                let confidence = if compared { confidence.min(Confidence::Medium) } else { confidence };
                let mut found = RuleMatch::new(*rule, span).with("name", name);
                found.confidence = Some(confidence);
                found.secret = Some(value.span);
                self.out.push(found);
            }
        }
    }
}

/// Arguments of a call together with what is known about their values.
pub(crate) struct Arguments<'a> {
    pub context: &'a Context<'a>,
    pub function: FunctionId,
    pub args: &'a [Arg],
}

impl Arguments<'_> {
    /// Text of the argument if it meets the condition.
    pub fn fulfil(&self, condition: &ArgCondition, regex: Option<&regex::Regex>) -> Option<String> {
        let args = self.args;
        let by_name = condition.name.as_ref().and_then(|n| args.iter().find(|a| a.name.as_deref() == Some(n)));
        let by_index = condition.index.and_then(|i| args.iter().filter(|a| a.name.is_none()).nth(i));
        // JavaScript passes options as an object literal.
        let in_options = condition.name.as_ref().and_then(|n| {
            args.iter().find_map(|a| match &a.value.kind {
                ExprKind::Map(entries) => entries.iter().find(|(k, _)| k.as_str() == Some(n)).map(|(_, v)| v),
                _ => None,
            })
        });
        let Some(argument) = by_name.or(by_index).map(|a| &a.value).or(in_options) else {
            return condition.missing.then(String::new);
        };
        if condition.missing {
            return None;
        }
        let constant = self.context.constant(argument, self.function);
        if condition.constant.is_some_and(|wanted| wanted != constant.is_some()) {
            return None;
        }
        if condition.assembled.is_some_and(|wanted| wanted != self.is_assembled(argument, 0)) {
            return None;
        }
        if !condition.types.is_empty() {
            let ExprKind::Name(_, Some(variable)) = &argument.kind else { return None };
            let declared = base_type_name(self.context.variable(*variable).ty.as_deref()?);
            if !condition.types.iter().any(|t| *t == declared) {
                return None;
            }
        }
        if let Some(regex) = regex {
            let text = match &constant {
                Some(Literal::Str(s) | Literal::Num(s) | Literal::Other(s)) => s.to_string(),
                Some(Literal::Bool(b)) => b.to_string(),
                Some(Literal::Null) => "null".into(),
                // Enum constants and the like are matched by their path.
                None => {
                    let path = argument.path()?;
                    codeforge_semantic::normalize_path(&path)
                }
            };
            if !regex.is_match(&text) {
                return None;
            }
            return Some(text);
        }
        Some(String::new())
    }

    /// A string built by concatenation, interpolation or formatting that is not constant.
    fn is_assembled(&self, expr: &Expr, depth: u32) -> bool {
        if depth > 6 || self.context.constant(expr, self.function).is_some() {
            return false;
        }
        let has_text = |parts: &[&Expr]| parts.iter().any(|p| self.contains_text(p, 0));
        match &expr.kind {
            ExprKind::Binary { op: BinaryOp::Add | BinaryOp::Concat | BinaryOp::Rem, left, right } => {
                has_text(&[left, right])
            }
            ExprKind::Template(parts) => parts.iter().any(|p| p.as_str().is_some()),
            ExprKind::Call { callee, args } => {
                let path = callee.path().unwrap_or_default();
                let name = path.rsplit(['.', ':']).next().unwrap_or(&path);
                let formats = matches!(name, "format" | "Sprintf" | "sprintf" | "Format" | "format!" | "formatted");
                formats
                    && (args.first().is_some_and(|a| a.value.as_str().is_some())
                        || matches!(&callee.kind, ExprKind::Member { object, .. } if object.as_str().is_some()))
                    && (args.len() > 1 || name != "format!")
            }
            ExprKind::Name(_, Some(var)) => {
                let value = self.context.single_definition(*var);
                value.is_some_and(|v| self.is_assembled(v, depth + 1))
            }
            _ => false,
        }
    }

    fn contains_text(&self, expr: &Expr, depth: u32) -> bool {
        match &expr.kind {
            ExprKind::Literal(Literal::Str(s)) => !s.is_empty(),
            ExprKind::Template(_) => true,
            ExprKind::Binary { op: BinaryOp::Add | BinaryOp::Concat, left, right } if depth < 50 => {
                self.contains_text(left, depth + 1) || self.contains_text(right, depth + 1)
            }
            _ => false,
        }
    }
}

/// Decides whether a string constant is plausibly a real secret.
fn credential_confidence(name: &str, value: &str) -> Option<Confidence> {
    let lower = value.to_lowercase();
    const PLACEHOLDERS: &[&str] = &[
        "example",
        "placeholder",
        "your",
        "xxx",
        "***",
        "...",
        "<",
        "${",
        "{{",
        "%(",
        "%s",
        "todo",
        "dummy",
        "redacted",
        "insert",
        "null",
        "undefined",
        "none",
        "env.",
        "getenv",
        "process.",
        "config.",
        "secret:",
        "vault:",
    ];
    // `credentials: "same-origin"`, `Access-Control-Allow-Credentials: true`
    const WORDS: &[&str] = &[
        "same-origin",
        "include",
        "omit",
        "true",
        "false",
        "basic",
        "bearer",
        "enabled",
        "disabled",
        "required",
        "optional",
    ];
    if WORDS.contains(&&*lower) || value.chars().filter(char::is_ascii_alphanumeric).count() < 4 {
        return None;
    }
    if value.contains(char::is_whitespace) || PLACEHOLDERS.iter().any(|p| lower.contains(p)) {
        return None;
    }
    // `PASSWORD_FIELD = "password"`, `token = "access_token"`: the value names the secret.
    let squash = |s: &str| s.chars().filter(|c| c.is_alphanumeric()).collect::<String>().to_lowercase();
    let (n, v) = (squash(name), squash(value));
    if v.is_empty() || n.contains(&v) || v.contains(&n) {
        return None;
    }
    // Identifiers of settings, header names, paths and URLs without credentials
    let is_constant_name = value.contains(['_', '-', '.'])
        && value.chars().all(|c| c.is_ascii_uppercase() || matches!(c, '_' | '-' | '.'));
    if is_constant_name || lower.starts_with("http") || value.starts_with(['/', '.', '#', '$', '%', '@', ':']) {
        return None;
    }
    let mut counts = BTreeMap::new();
    value.chars().for_each(|c| *counts.entry(c).or_insert(0u32) += 1);
    let len = value.chars().count() as f64;
    let entropy: f64 = counts.values().map(|n| f64::from(*n) / len).map(|p| -p * p.log2()).sum();
    if counts.len() <= 2 {
        return None;
    }
    let mixed = value.chars().any(|c| c.is_ascii_digit()) && value.chars().any(char::is_alphabetic);
    Some(if mixed && value.len() >= 8 && entropy >= 2.5 { Confidence::High } else { Confidence::Medium })
}

fn match_regex(rule: usize, matcher: &RegexMatcher, compiled: &Compiled, input: &MatchInput, out: &mut Vec<RuleMatch>) {
    let Some(regex) = &compiled.regex else { return };
    // `whole` is hidden for confidential matches: the pattern may cover only a part of the secret.
    let mut report = |text: &str, offset: usize, whole: Option<Span>| {
        for found in regex.find_iter(text) {
            let span = Span::new(offset + found.start(), offset + found.end());
            let mut result = RuleMatch::new(rule, span);
            if matcher.secret {
                result.secret = whole.or(Some(span));
            } else {
                result = result.with("match", found.as_str().trim());
            }
            out.push(result);
        }
    };
    match matcher.target {
        RegexTarget::Line => {
            let mut offset = 0;
            for line in input.source.split_inclusive('\n') {
                report(line.trim_end_matches(['\n', '\r']), offset, None);
                offset += line.len();
            }
        }
        RegexTarget::Comment => {
            input.comments.iter().for_each(|c| report(c.span.text(input.source), c.span.start as usize, None))
        }
        RegexTarget::String => {
            for span in string_spans(input.root) {
                report(span.text(input.source), span.start as usize, Some(span));
            }
        }
    }
}

/// Spans of all string literals, including their quotes.
fn string_spans(root: Node) -> Vec<Span> {
    let mut out = Vec::new();
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        if codeforge_languages::is_string_literal(node.kind()) {
            out.push(Span::new(node.start_byte(), node.end_byte()));
        } else {
            let mut cursor = node.walk();
            stack.extend(node.children(&mut cursor));
        }
    }
    out.sort();
    out
}

fn match_query(rule: usize, compiled: &Compiled, input: &MatchInput, out: &mut Vec<RuleMatch>) {
    let Some(query) = compiled.queries.get(&input.context.module.language).map(|q| q.get()) else { return };
    let capture = query.capture_index_for_name("match").expect("checked during validation");
    let mut cursor = QueryCursor::new();
    let mut matches = cursor.matches(query, input.root, input.source.as_bytes());
    while let Some(found) = matches.next() {
        for node in found.nodes_for_capture_index(capture) {
            let span = Span::new(node.start_byte(), node.end_byte());
            let first_line = span.text(input.source).lines().next().unwrap_or("").trim();
            out.push(RuleMatch::new(rule, span).with("match", first_line));
        }
    }
}

fn match_function(
    rule: usize,
    matcher: &FunctionMatcher,
    compiled: &Compiled,
    input: &MatchInput,
    out: &mut Vec<RuleMatch>,
) {
    let module = input.context.module;
    let carries = |annotations: &[Annotation], wanted: &[String]| {
        annotations.iter().any(|a| wanted.iter().any(|w| annotation_matches(w, &a.name)))
    };
    if matcher.used_elsewhere {
        let in_functions = module.functions.iter().any(|f| carries(&f.annotations, &matcher.lacks));
        if !in_functions && !module.types.iter().any(|t| carries(&t.annotations, &matcher.lacks)) {
            return;
        }
    }
    for (id, function) in module.functions.iter().enumerate() {
        if !carries(&function.annotations, &matcher.annotated) {
            continue;
        }
        let owner = function.owner.map(|o| &module.types[o as usize]);
        if carries(&function.annotations, &matcher.lacks)
            || owner.is_some_and(|o| carries(&o.annotations, &matcher.lacks))
        {
            continue;
        }
        if !compiled.targets.is_empty() && calls_any(input, id as FunctionId, &compiled.targets) {
            continue;
        }
        let mut span = function.name_span;
        if !matcher.parameter_annotated.is_empty() {
            let param = function.params.iter().find(|p| {
                carries(&p.annotations, &matcher.parameter_annotated)
                    && !carries(&p.annotations, &matcher.parameter_lacks)
            });
            match param {
                Some(param) => span = param.span,
                None => continue,
            }
        }
        out.push(RuleMatch::new(rule, span).with("name", &*function.name));
    }
}

fn calls_any(input: &MatchInput, function: FunctionId, patterns: &[PathPattern]) -> bool {
    let mut found = false;
    let body = input.context.module.functions[function as usize].body.as_deref().unwrap_or_default();
    visit::walk_body(body, &mut |e| {
        if let ExprKind::Call { callee, .. } = &e.kind {
            let raw = codeforge_semantic::normalize_path(&callee.path().unwrap_or_default());
            let canonical = input.context.callee_path(callee, function).unwrap_or_else(|| raw.clone());
            found |= patterns.iter().any(|p| matches_call(p, &raw, &canonical));
        }
    });
    found
}
