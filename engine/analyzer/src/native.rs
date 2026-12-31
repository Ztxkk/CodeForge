//! Checks that need more than a pattern. Their metadata lives in the built-in rule packs,
//! which refer to them as `native: <name>`.

use crate::identifiers::{Identifiers, contains_word};
use crate::metrics::{FunctionMetrics, qualified_name};
use crate::walk::{Item, walk};
use codeforge_core::config::Thresholds;
use codeforge_core::{Confidence, Language, Span};
use codeforge_flow::{Cfg, Op, liveness, resource};
use codeforge_ir::*;
use codeforge_languages::LexicalInfo;
use codeforge_rules::RuleSet;
use codeforge_semantic::{Callee, Context};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};

/// Finding of the per-file stage, before positions and snippets are resolved.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RawFinding {
    pub rule: u32,
    pub span: Span,
    pub message: String,
    pub confidence: Option<Confidence>,
    pub evidence: Vec<(Span, String)>,
    /// Imported name of an unused import. Other files may import it from here.
    pub imported: Option<String>,
}

/// Native rules that work on single files. The others belong to the project stage.
pub const FILE_CHECKS: &[&str] = &[
    "xxe-parser",
    "password-comparison",
    "resource-leak",
    "use-after-free",
    "double-free",
    "self-assignment",
    "identical-operands",
    "identical-branches",
    "assignment-in-condition",
    "repeated-condition",
    "string-reference-comparison",
    "mutable-default",
    "jump-in-finally",
    "duplicate-key",
    "equals-hashcode",
    "infinite-recursion",
    "nan-comparison",
    "empty-catch",
    "empty-specific-catch",
    "broad-catch",
    "unused-variable",
    "unused-import",
    "unused-function",
    "dead-store",
    "unreachable-code",
    "cyclomatic-complexity",
    "cognitive-complexity",
    "function-length",
    "parameter-count",
    "nesting-depth",
    "file-length",
    "type-size",
    "loose-equality",
    "none-equality",
];
#[cfg(test)]
pub const PROJECT_CHECKS: &[&str] = &["duplicate-code", "circular-dependency", "vulnerable-dependency"];

pub struct FileInput<'a> {
    pub path: &'a str,
    pub source: &'a str,
    pub module: &'a Module,
    pub context: &'a Context<'a>,
    pub lexical: &'a LexicalInfo,
    pub identifiers: &'a Identifiers<'a>,
    pub metrics: &'a [FunctionMetrics],
    pub thresholds: &'a Thresholds,
    pub rules: &'a RuleSet,
}

pub fn check(input: &FileInput, cfgs: &[Option<Cfg>]) -> Vec<RawFinding> {
    let language = input.module.language;
    let enabled = FILE_CHECKS
        .iter()
        .filter_map(|name| input.rules.native(name).map(|rule| (*name, rule)))
        .filter(|(_, rule)| input.rules.applies_to(*rule, input.path, language))
        .collect();
    let mut checker = Checker { input, module: input.module, enabled, out: Vec::new() };
    checker.structure();
    checker.sizes();
    checker.types();
    checker.unused_imports();
    checker.unused_functions();
    checker.unused_variables();
    for (id, cfg) in cfgs.iter().enumerate() {
        if let Some(cfg) = cfg {
            checker.flow(id as FunctionId, cfg);
        }
    }
    checker.out
}

struct Checker<'i, 'a> {
    input: &'i FileInput<'a>,
    module: &'a Module,
    enabled: HashMap<&'static str, usize>,
    out: Vec<RawFinding>,
}

impl<'a> Checker<'_, 'a> {
    fn report(&mut self, check: &str, span: Span, values: &[(&str, &str)]) -> Option<&mut RawFinding> {
        debug_assert!(FILE_CHECKS.contains(&check), "{check}");
        let rule = *self.enabled.get(check)?;
        let message = self.input.rules.message(rule, values);
        self.out.push(RawFinding {
            rule: rule as u32,
            span,
            message,
            confidence: None,
            evidence: Vec::new(),
            imported: None,
        });
        self.out.last_mut()
    }

    fn is(&self, languages: &[Language]) -> bool {
        languages.contains(&self.module.language)
    }

    /// Source text without whitespace, for structural comparison.
    fn squeezed(&self, span: Span) -> String {
        span.text(self.input.source).split_whitespace().collect::<Vec<_>>().join(" ")
    }

    fn block_text(&self, body: &[Stmt]) -> Option<String> {
        let span = Span { start: body.first()?.span.start, end: body.last()?.span.end };
        Some(self.squeezed(span))
    }

    // ---- structure ----------------------------------------------------------------------

    fn structure(&mut self) {
        for (id, function) in self.module.functions.iter().enumerate() {
            self.mutable_defaults(function);
            let Some(body) = &function.body else { continue };
            self.xml_parsers(id as FunctionId, body);
            // `if` statements that continue a chain are handled with its head.
            let mut chained: HashSet<Span> = HashSet::new();
            let mut query_arguments: Vec<Span> = Vec::new();
            walk(body, &mut |item| match item {
                Item::Stmt(stmt) => self.statement(stmt, &mut chained),
                Item::Expr(expr) => self.expression(expr, &mut query_arguments),
            });
        }
        for field in self.module.types.iter().flat_map(|t| &t.fields) {
            if let Some(init) = &field.init {
                visit::walk_expr(init, &mut |e| self.expression(e, &mut Vec::new()));
            }
        }
    }

    fn statement(&mut self, stmt: &Stmt, chained: &mut HashSet<Span>) {
        match &stmt.kind {
            StmtKind::If { cond, then, otherwise } => {
                self.assignment_in_condition(cond);
                if let Some(otherwise) = otherwise
                    && let (Some(a), Some(b)) = (self.block_text(then), self.block_text(otherwise))
                    && a == b
                {
                    self.report("identical-branches", stmt.span, &[]);
                }
                if !chained.contains(&stmt.span) {
                    self.repeated_conditions(cond, otherwise.as_deref(), chained);
                }
            }
            StmtKind::Loop(l) if matches!(l.kind, LoopKind::While | LoopKind::DoWhile) => {
                l.cond.iter().for_each(|c| self.assignment_in_condition(c));
            }
            StmtKind::Switch { cases, .. } => {
                let mut seen = HashSet::new();
                for case in cases.iter().filter(|c| c.guard.is_none() && c.bindings.is_empty()) {
                    for label in case.labels.iter().filter(|l| l.is_literal()) {
                        let text = self.squeezed(label.span);
                        if !seen.insert(text.clone()) {
                            self.report("repeated-condition", label.span, &[("value", &shorten(&text))]);
                        }
                    }
                }
            }
            StmtKind::Try(t) => {
                for catch in &t.catches {
                    self.catch(catch);
                }
                if let Some(finally) = &t.finally {
                    self.jumps_in_finally(finally, false);
                }
            }
            _ => {}
        }
    }

    fn repeated_conditions(&mut self, first: &Expr, otherwise: Option<&[Stmt]>, chained: &mut HashSet<Span>) {
        let mut seen = HashSet::from([self.squeezed(first.span)]);
        let mut rest = otherwise;
        while let Some([Stmt { kind: StmtKind::If { cond, otherwise, .. }, span }]) = rest {
            chained.insert(*span);
            let text = self.squeezed(cond.span);
            if !seen.insert(text.clone()) && !has_effects(cond) {
                self.report("repeated-condition", cond.span, &[("value", &shorten(&text))]);
            }
            rest = otherwise.as_deref();
        }
    }

    fn assignment_in_condition(&mut self, cond: &Expr) {
        match &cond.kind {
            ExprKind::Assign { target, value, op: None } if value.is_literal() => {
                let name = self.squeezed(target.span);
                self.report("assignment-in-condition", cond.span, &[("name", &name)]);
            }
            ExprKind::Unary { op: UnaryOp::Not, operand } => self.assignment_in_condition(operand),
            ExprKind::Binary { op: BinaryOp::And | BinaryOp::Or, left, right } => {
                self.assignment_in_condition(left);
                self.assignment_in_condition(right);
            }
            _ => {}
        }
    }

    fn jumps_in_finally(&mut self, body: &[Stmt], in_loop: bool) {
        for stmt in body {
            let leaves = match &stmt.kind {
                StmtKind::Return(_) => true,
                StmtKind::Break(label) | StmtKind::Continue(label) => !in_loop || label.is_some(),
                _ => false,
            };
            if leaves {
                self.report("jump-in-finally", stmt.span, &[]);
            }
            let in_loop = in_loop || matches!(stmt.kind, StmtKind::Loop(_) | StmtKind::Switch { .. });
            for nested in visit::bodies(stmt) {
                self.jumps_in_finally(nested, in_loop);
            }
        }
    }

    fn catch(&mut self, catch: &Catch) {
        // Failures of these are ordinary outcomes that code routinely ignores on purpose.
        const EXPECTED: &[&str] = &[
            "ImportError",
            "ModuleNotFoundError",
            "KeyboardInterrupt",
            "StopIteration",
            "FileNotFoundError",
            "ProcessLookupError",
        ];
        const INTENTIONAL: &[&str] = &["ignored", "ignore", "expected", "_", "unused"];
        if catch.types.iter().any(|t| &**t == SUPPRESSED) {
            return;
        }
        let base_names: Vec<&str> = catch.types.iter().map(|t| base_type_name(t)).collect();
        let intentional = catch.binding.as_ref().is_some_and(|b| INTENTIONAL.contains(&&*b.name))
            || (!base_names.is_empty() && base_names.iter().all(|t| EXPECTED.contains(t)));
        let has_comment = self.input.lexical.comments.iter().any(|c| catch.span.contains(c.span));
        let is_empty = catch.body.iter().all(|s| matches!(&s.kind, StmtKind::Block(b) if b.is_empty()));
        if is_empty && !has_comment && !intentional {
            let broad = base_names.is_empty()
                || base_names.iter().any(|t| matches!(*t, "Exception" | "BaseException" | "Throwable" | "Error"));
            let check = if broad { "empty-catch" } else { "empty-specific-catch" };
            self.report(check, catch.span, &[("name", &base_names.join("`, `"))]);
        }

        let mut rethrows = false;
        walk(&catch.body, &mut |item| rethrows |= matches!(item, Item::Stmt(Stmt { kind: StmtKind::Throw(_), .. })));
        if rethrows {
            return;
        }
        if self.is(&[Language::Python]) {
            if catch.types.is_empty() || base_names.contains(&"BaseException") {
                self.report("broad-catch", catch.span, &[("value", "`KeyboardInterrupt` and `SystemExit`")]);
            }
        } else if base_names.contains(&"Throwable") {
            self.report(
                "broad-catch",
                catch.span,
                &[("value", "`OutOfMemoryError` and other errors of the virtual machine")],
            );
        }
    }

    fn expression(&mut self, expr: &Expr, query_arguments: &mut Vec<Span>) {
        match &expr.kind {
            ExprKind::Assign { target, value, op: None } => {
                let text = self.squeezed(target.span);
                // `dict = dict` in a Python module or class re-exports a builtin.
                let reexports = self.is(&[Language::Python]) && matches!(target.kind, ExprKind::Name(..));
                // The text of the whole assignment excludes `x = await x` and the C++ initialiser `x{x}`.
                let is_same = self.squeezed(value.span) == text
                    && self.squeezed(expr.span).replace(' ', "") == format!("{text}={text}").replace(' ', "");
                if !reexports
                    && matches!(target.kind, ExprKind::Name(..) | ExprKind::Member { .. })
                    && !has_effects(target)
                    && is_same
                {
                    self.report("self-assignment", expr.span, &[("name", &text)]);
                }
            }
            ExprKind::Binary { op, left, right } => self.binary(expr, *op, left, right, query_arguments),
            ExprKind::Map(entries) => self.duplicate_keys(entries),
            ExprKind::Call { callee, args } => {
                if let ExprKind::Member { object, property } = &callee.kind
                    && matches!(&**property, "equals" | "Equals" | "contentEquals")
                    && let [argument] = args.as_slice()
                {
                    self.password_comparison(expr, object, &argument.value);
                }
                // Query builders overload the operators: `filter(User.name == None)`.
                let name = callee.path().unwrap_or_default();
                let name = name.rsplit('.').next().unwrap_or(&name);
                if matches!(name, "filter" | "where" | "and_" | "or_" | "having" | "join" | "outerjoin" | "select") {
                    query_arguments.push(expr.span);
                }
            }
            _ => {}
        }
    }

    fn binary(&mut self, expr: &Expr, op: BinaryOp, left: &Expr, right: &Expr, query_arguments: &[Span]) {
        use BinaryOp::*;
        // The IR treats membership tests like comparisons, because both validate a value.
        let operator = Span { start: left.span.end, end: right.span.start }.text(self.input.source);
        if operator.split(|c: char| !c.is_alphabetic()).any(|w| matches!(w, "in" | "instanceof")) {
            return;
        }
        let equality = matches!(op, Eq | Ne | Identical | NotIdentical);
        // `Error::New<Error>(...)` and `T && T` can be templates and references in C++.
        let is_ambiguous = self.is(&[Language::Cpp]) && matches!(op, Lt | Gt | And);
        let compared = !is_ambiguous && matches!(op, Sub | Div | Rem | And | Or | Lt | Le | Gt | Ge) || equality;
        if compared && !left.is_literal() && !has_effects(left) {
            let text = self.squeezed(left.span);
            // `x != x` is the portable test for NaN, `x == x` its opposite.
            let nan_test =
                (matches!(op, Ne | NotIdentical) && left.path().is_some()) || (equality && left.as_name().is_some());
            if text == self.squeezed(right.span) && !nan_test {
                self.report("identical-operands", expr.span, &[("value", &shorten(&text))]);
            }
        }
        if !equality {
            return;
        }
        let is_nan = |e: &Expr| {
            let path = e.path().unwrap_or_default();
            match path.rsplit('.').next() {
                Some("NaN" | "NAN" | "NaN()") => true,
                Some("nan") => matches!(path.as_str(), "math.nan" | "np.nan" | "numpy.nan"),
                _ => false,
            }
        };
        if is_nan(left) || is_nan(right) {
            self.report("nan-comparison", expr.span, &[]);
        }
        self.password_comparison(expr, left, right);

        let null = |e: &Expr| matches!(e.kind, ExprKind::Literal(Literal::Null));
        let has_null = null(left) || null(right);
        match self.module.language {
            Language::Java if !has_null => {
                let is_string = |e: &Expr| match &e.kind {
                    ExprKind::Literal(Literal::Str(_)) => e.span.text(self.input.source).starts_with('"'),
                    ExprKind::Name(_, Some(var)) => self.input.context.variable(*var).ty.as_deref() == Some("String"),
                    _ => false,
                };
                let one_literal = [left, right].iter().any(|e| e.is_literal() && is_string(e));
                if one_literal || (is_string(left) && is_string(right)) {
                    self.report("string-reference-comparison", expr.span, &[]);
                }
            }
            Language::JavaScript | Language::TypeScript if matches!(op, Eq | Ne) && !has_null => {
                let is_typeof = |e: &Expr| e.span.text(self.input.source).starts_with("typeof");
                if !is_typeof(left) && !is_typeof(right) {
                    self.report("loose-equality", expr.span, &[]);
                }
            }
            Language::Python
                if matches!(op, Eq | Ne) && has_null && !query_arguments.iter().any(|s| s.contains(expr.span)) =>
            {
                self.report("none-equality", expr.span, &[]);
            }
            _ => {}
        }
    }

    /// Two different passwords compared with each other: a stored one and the one entered.
    fn password_comparison(&mut self, expr: &Expr, left: &Expr, right: &Expr) {
        let password = |e: &Expr| -> Option<bool> {
            let (name, stored) = match &e.kind {
                ExprKind::Name(name, _) => (name.to_string(), false),
                ExprKind::Member { property, .. } => (property.to_string(), true),
                ExprKind::Index { index, .. } => (index.as_str()?.to_string(), true),
                ExprKind::Call { callee, args } if args.is_empty() => {
                    let path = callee.path()?;
                    (path.rsplit('.').next()?.to_string(), true)
                }
                _ => return None,
            };
            let name = name.to_lowercase();
            let is_password = ["password", "passwd", "passwort", "pwd"].iter().any(|p| name.ends_with(p));
            let is_form_check = ["confirm", "repeat", "again", "retype", "old", "new", "re_", "second"]
                .iter()
                .any(|p| name.contains(p));
            (is_password && !is_form_check).then_some(stored)
        };
        if let (Some(a), Some(b)) = (password(left), password(right))
            && (a || b)
            && self.squeezed(left.span) != self.squeezed(right.span)
        {
            self.report("password-comparison", expr.span, &[]);
        }
    }

    fn duplicate_keys(&mut self, entries: &[(Expr, Expr)]) {
        let mut seen: HashSet<String> = HashSet::new();
        for (key, value) in entries {
            match &key.kind {
                ExprKind::Literal(literal) => {
                    let text = match literal {
                        Literal::Str(s) => format!("\"{s}\""),
                        _ => self.squeezed(key.span),
                    };
                    if !seen.insert(text) {
                        let name = shorten(&self.squeezed(key.span));
                        self.report("duplicate-key", key.span, &[("name", &name)]);
                    }
                }
                // Entries after a spread override its values on purpose.
                _ if !matches!(value.kind, ExprKind::Lambda(_)) => seen.clear(),
                _ => {}
            }
        }
    }

    fn mutable_defaults(&mut self, function: &Function) {
        if !self.is(&[Language::Python]) {
            return;
        }
        for param in &function.params {
            let (Some(default), Some(binding)) = (&param.default, param.bindings.first()) else { continue };
            let is_mutable = match &default.kind {
                ExprKind::Sequence(_) => default.span.text(self.input.source).starts_with(['[', '{']),
                ExprKind::Map(_) => true,
                ExprKind::Call { callee, args } if args.is_empty() => {
                    matches!(callee.as_name().map(|n| &**n), Some("list" | "dict" | "set"))
                }
                _ => false,
            };
            if is_mutable
                && binding.var.is_some_and(|var| shares_value(var, function.body.as_deref().unwrap_or_default()))
            {
                self.report("mutable-default", default.span, &[("name", &binding.name)]);
            }
        }
    }

    fn xml_parsers(&mut self, id: FunctionId, body: &[Stmt]) {
        if !self.is(&[Language::Java, Language::Kotlin]) {
            return;
        }
        const FACTORIES: &[&str] = &[
            "DocumentBuilderFactory.newInstance",
            "SAXParserFactory.newInstance",
            "XMLInputFactory.newInstance",
            "XMLInputFactory.newFactory",
            "XMLReaderFactory.createXMLReader",
        ];
        const HARDENING: &[&str] = &[
            "setFeature",
            "setProperty",
            "setAttribute",
            "setExpandEntityReferences",
            "setXMLResolver",
            "setEntityResolver",
        ];
        let mut created = Vec::new();
        let mut hardened = false;
        visit::walk_body(body, &mut |e| {
            let ExprKind::Call { callee, .. } = &e.kind else { return };
            let path = self.input.context.callee_path(callee, id).unwrap_or_default();
            if let Some(factory) = FACTORIES.iter().find(|f| path == **f || path.ends_with(&format!(".{f}"))) {
                created.push((e.span, *factory));
            }
            hardened |= path.rsplit('.').next().is_some_and(|n| HARDENING.contains(&n));
        });
        // Kotlin property syntax: `factory.isExpandEntityReferences = false`
        hardened |=
            self.module.functions[id as usize].span.text(self.input.source).contains("isExpandEntityReferences");
        if !hardened {
            for (span, factory) in created {
                self.report("xxe-parser", span, &[("callee", factory)]);
            }
        }
    }

    // ---- sizes --------------------------------------------------------------------------

    fn sizes(&mut self) {
        let limits = self.input.thresholds;
        for f in self.input.metrics {
            let span = self.name_span(f.span);
            let exceeds = |value: u32, limit: u32| (value > limit).then(|| value.to_string());
            if let Some(value) = exceeds(f.cyclomatic, limits.cyclomatic_complexity) {
                let value = format!("{value} (limit {})", limits.cyclomatic_complexity);
                self.report("cyclomatic-complexity", span, &[("name", &f.name), ("value", &value)]);
            }
            if let Some(value) = exceeds(f.cognitive, limits.cognitive_complexity) {
                let value = format!("{value} (limit {})", limits.cognitive_complexity);
                self.report("cognitive-complexity", span, &[("name", &f.name), ("value", &value)]);
            }
            if let Some(value) = exceeds(f.lines, limits.function_lines) {
                let value = format!("{value} lines (limit {})", limits.function_lines);
                self.report("function-length", span, &[("name", &f.name), ("value", &value)]);
            }
            // The primary constructor of a Kotlin class is its list of properties.
            let is_property_list = f.is_constructor && self.is(&[Language::Kotlin]);
            if let Some(value) = exceeds(f.parameters, limits.parameters).filter(|_| !is_property_list) {
                let value = format!("{value} parameters (limit {})", limits.parameters);
                self.report("parameter-count", span, &[("name", &f.name), ("value", &value)]);
            }
            if let Some(value) = exceeds(f.nesting, limits.nesting_depth) {
                self.report("nesting-depth", span, &[("name", &f.name), ("value", &value)]);
            }
        }
        if self.input.lexical.code_lines > limits.file_lines {
            let value = format!("{} lines of code (limit {})", self.input.lexical.code_lines, limits.file_lines);
            self.report("file-length", Span::default(), &[("value", &value)]);
        }
        for ty in &self.module.types {
            if ty.methods.len() as u32 > limits.type_methods {
                let value = format!("{} methods (limit {})", ty.methods.len(), limits.type_methods);
                self.report("type-size", ty.name_span, &[("name", &ty.name), ("value", &value)]);
            }
        }
    }

    fn name_span(&self, function: Span) -> Span {
        self.module.functions.iter().find(|f| f.span == function).map_or(function, |f| {
            if &*f.name == "<lambda>" { Span { start: f.span.start, end: f.span.start + 1 } } else { f.name_span }
        })
    }

    // ---- types --------------------------------------------------------------------------

    fn types(&mut self) {
        for ty in self.module.types.iter().filter(|t| t.kind != TypeKind::Interface) {
            let method = |name: &str, params: usize| {
                ty.methods.iter().map(|m| &self.module.functions[*m as usize]).find(|f| {
                    let takes_object =
                        f.params.iter().all(|p| p.ty.as_deref().is_some_and(|t| base_type_name(t) == "Object"));
                    &*f.name == name && f.params.len() == params && takes_object && !f.modifiers.is_static
                })
            };
            let (present, span) = match (method("equals", 1), method("hashCode", 0)) {
                (Some(equals), None) => ("equals", equals.name_span),
                (None, Some(hash)) => ("hashCode", hash.name_span),
                _ => continue,
            };
            self.report("equals-hashcode", span, &[("name", &ty.name), ("value", present)]);
        }
    }

    // ---- unused code --------------------------------------------------------------------

    fn unused_imports(&mut self) {
        let language = self.module.language;
        // Packages re-export names from here.
        if !self.enabled.contains_key("unused-import") || self.input.path.ends_with("__init__.py") {
            return;
        }
        let import_spans: Vec<Span> = self.module.imports.iter().map(|i| i.span).collect();
        let used: HashSet<&str> = self
            .input
            .identifiers
            .iter()
            .filter(|(offset, _)| !import_spans.iter().any(|s| s.start <= *offset && *offset < s.end))
            .map(|(_, name)| name)
            .collect();
        let jsx = self.input.path.ends_with("sx");
        for import in &self.module.imports {
            if import.side_effect || import.wildcard || &*import.module == "__future__" {
                continue;
            }
            let mut locals: Vec<(&str, Span)> = import.names.iter().map(|n| (&*n.local, n.span)).collect();
            if let Some(alias) = &import.alias {
                locals.push((alias, import.span));
            } else if locals.is_empty() {
                // `import a.b` binds `a` in Python and `b` elsewhere.
                let module = &*import.module;
                let local = match language {
                    Language::Python => module.split('.').next(),
                    _ => module.rsplit(['.', '\\', '/']).next(),
                };
                locals.extend(local.map(|l| (l, import.span)));
            }
            for (name, span) in locals {
                let implicit = match language {
                    Language::Kotlin => is_kotlin_operator(name),
                    Language::JavaScript | Language::TypeScript => jsx && name == "React",
                    _ => false,
                };
                if name.is_empty()
                    || name.starts_with("__")
                    || implicit
                    || used.contains(name)
                    || self.mentioned(name, import.span)
                {
                    continue;
                }
                if let Some(finding) = self.report("unused-import", span, &[("name", name)]) {
                    finding.imported = Some(name.to_string());
                }
            }
        }
    }

    /// Documentation comments and strings (`"Foo"` as a forward reference) can refer to a name.
    fn mentioned(&self, name: &str, import: Span) -> bool {
        let source = self.input.source;
        let line_end = source[import.end as usize..].find('\n').map_or(source.len(), |i| import.end as usize + i);
        let marked = source[import.end as usize..line_end].contains("noqa");
        marked
            || self.input.lexical.comments.iter().any(|c| contains_word(c.span.text(source), name))
            || self.input.identifiers.in_strings(name, source)
    }

    fn unused_functions(&mut self) {
        if !self.enabled.contains_key("unused-function") {
            return;
        }
        let language = self.module.language;
        let mut counts: HashMap<&str, u32> = HashMap::new();
        self.input.identifiers.iter().for_each(|(_, name)| *counts.entry(name).or_default() += 1);
        let is_ecma = self.is(&[Language::JavaScript, Language::TypeScript]);
        // Functions of a classic script are visible to other scripts of the page.
        let is_module = is_ecma
            && (!self.module.imports.is_empty()
                || counts.contains_key("exports")
                || self.module.functions.iter().any(|f| f.modifiers.public && f.parent == Some(0)));
        const CALLED_BY_RUNTIME: &[&str] =
            &["readObject", "writeObject", "readResolve", "writeReplace", "readObjectNoData", "main", "Main"];
        for (id, function) in self.module.functions.iter().enumerate() {
            let is_method = function.kind == FunctionKind::Method;
            let is_plain = function.kind == FunctionKind::Function && function.parent == Some(0);
            let place = match language {
                Language::Python if is_method && function.name.starts_with("__") && !function.name.ends_with("__") => {
                    "its class"
                }
                Language::Java
                | Language::Kotlin
                | Language::CSharp
                | Language::Php
                | Language::JavaScript
                | Language::TypeScript
                    if is_method && function.modifiers.private =>
                {
                    "its class"
                }
                Language::Kotlin if is_plain && function.modifiers.private => "its file",
                Language::JavaScript | Language::TypeScript if is_plain && is_module && !function.modifiers.public => {
                    "its module"
                }
                Language::C if is_plain && function.modifiers.is_static => "its file",
                Language::Lua if function.modifiers.private && is_plain => "its file",
                _ => continue,
            };
            let name = &*function.name;
            let unity = language == Language::CSharp
                && function.owner.is_some_and(|o| !self.module.types[o as usize].supertypes.is_empty());
            let event_handler =
                function.params.iter().any(|p| p.ty.as_deref().is_some_and(|t| t.ends_with("EventArgs")));
            if function.body.is_none()
                || !function.annotations.is_empty()
                || CALLED_BY_RUNTIME.contains(&name)
                || name.starts_with("<")
                || (language == Language::Php && name.starts_with("__"))
                || unity
                || event_handler
                || counts.get(name).copied().unwrap_or(0) != 1
                || self.input.identifiers.in_strings(name, self.input.source)
            {
                continue;
            }
            let name = qualified_name(self.module, id as FunctionId);
            self.report("unused-function", function.name_span, &[("name", &name), ("value", place)]);
        }
    }

    /// Functions whose variables can be read by name at run time.
    fn reads_scope_dynamically(&self, function: FunctionId) -> bool {
        const READERS: &[&str] = &[
            "eval",
            "exec",
            "locals",
            "vars",
            "compact",
            "extract",
            "get_defined_vars",
            "include",
            "include_once",
            "require",
            "require_once",
        ];
        let span = self.module.functions[function as usize].span;
        let calls_reader = self.input.identifiers.within(span).iter().any(|(_, name)| READERS.contains(name));
        calls_reader
            || (self.is(&[Language::Php])
                && ["$$", "include", "require", "compact("].iter().any(|t| span.text(self.input.source).contains(t)))
    }

    fn unused_variables(&mut self) {
        let managed = self.managed_bindings();
        for variable in &self.module.variables {
            let candidate = variable.kind == VariableKind::Local
                && variable.reads == 0
                && !variable.captured
                && !variable.escapes
                && !variable.destructured
                && !variable.name.is_empty()
                && !variable.name.starts_with('_')
                && !managed.contains(&variable.span);
            if !candidate || !self.is_plain_value(variable) {
                continue;
            }
            let function = &self.module.functions[variable.function as usize];
            let occurrences =
                self.input.identifiers.within(function.span).iter().filter(|(_, n)| **n == *variable.name).count();
            // More occurrences than the IR knows of: a macro, a type query or another construct.
            if occurrences as u32 > 1 + variable.writes || self.reads_scope_dynamically(variable.function) {
                continue;
            }
            self.report("unused-variable", variable.span, &[("name", &variable.name)]);
        }
    }

    /// Objects can do their work in the constructor and destructor (`std::lock_guard`).
    fn is_plain_value(&self, variable: &Variable) -> bool {
        const PLAIN: &[&str] = &[
            "int", "unsigned", "long", "short", "char", "bool", "float", "double", "size_t", "auto", "string",
            "int32_t", "int64_t", "uint8_t", "uint16_t", "uint32_t", "uint64_t", "int8_t", "int16_t", "signed",
            "wchar_t",
        ];
        match self.module.language {
            Language::Cpp => variable
                .ty
                .as_deref()
                .is_some_and(|t| t.contains('*') || PLAIN.contains(&base_type_name(t)) && base_type_name(t) != "auto"),
            // The compiler reports these, and drop order can matter.
            Language::Rust | Language::Go => false,
            _ => true,
        }
    }

    /// Variables that exist to keep a resource open.
    fn managed_bindings(&self) -> HashSet<Span> {
        let mut out = HashSet::new();
        for body in self.module.functions.iter().filter_map(|f| f.body.as_deref()) {
            walk(body, &mut |item| {
                if let Item::Stmt(Stmt { kind: StmtKind::Let { bindings, managed: true, .. }, .. }) = item {
                    out.extend(bindings.iter().map(|b| b.span));
                }
            });
        }
        out
    }

    // ---- data flow ----------------------------------------------------------------------

    fn flow(&mut self, id: FunctionId, cfg: &Cfg) {
        let context = self.input.context;
        if !self.has_conditional_code(id) {
            for span in cfg.unreachable_code() {
                self.report("unreachable-code", span, &[]);
            }
            self.dead_stores(id, cfg);
        }
        for leak in resource::leaks(cfg, context, id) {
            let name = context.variable(leak.var).name.clone();
            let state = if leak.partial { "not released on every path" } else { "never released" };
            self.report("resource-leak", leak.span, &[("name", &name), ("callee", &leak.what), ("value", state)]);
        }
        for misuse in resource::use_after_free(cfg, context) {
            let name = context.variable(misuse.var).name.clone();
            let check = if misuse.double_free { "double-free" } else { "use-after-free" };
            if let Some(finding) = self.report(check, misuse.used, &[("name", &name)]) {
                finding.evidence.push((misuse.freed, "released here".into()));
                finding
                    .evidence
                    .push((misuse.used, if misuse.double_free { "released again" } else { "used here" }.into()));
            }
        }
        self.infinite_recursion(id, cfg);
    }

    /// Parts of the function are compiled only under some conditions, or could not be parsed.
    /// The order of its statements then says little.
    fn has_conditional_code(&self, id: FunctionId) -> bool {
        let span = self.module.functions[id as usize].span;
        let markers: &[&str] = match self.module.language {
            Language::Rust => &["#[cfg", "cfg!("],
            Language::C | Language::Cpp | Language::CSharp => &["#if", "#elif"],
            _ => &[],
        };
        let text = span.text(self.input.source);
        markers.iter().any(|m| text.contains(m)) || self.module.syntax_errors.iter().any(|e| span.contains(*e))
    }

    fn dead_stores(&mut self, id: FunctionId, cfg: &Cfg) {
        let Some(body) = self.module.functions[id as usize].body.as_deref().filter(|_| id != 0) else { return };
        let dead = liveness::dead_stores(cfg, self.module);
        if dead.is_empty() || self.reads_scope_dynamically(id) {
            return;
        }
        let mut values: BTreeMap<Span, (&Expr, bool)> = BTreeMap::new();
        walk(body, &mut |item| match item {
            Item::Stmt(Stmt { kind: StmtKind::Let { bindings, init: Some(init), managed: false, .. }, .. }) => {
                values.extend(bindings.iter().map(|b| (b.span, (init, true))));
            }
            Item::Expr(Expr { kind: ExprKind::Assign { target, value, .. }, .. }) => {
                values.insert(target.span, (value, false));
            }
            _ => {}
        });
        for store in dead {
            let variable = self.input.context.variable(store.var);
            let Some((value, declares)) = values.get(&store.span) else { continue };
            // Defensive initial values and clearing a reference are deliberate.
            let mut value = *value;
            // `a = b = 0`
            while let ExprKind::Assign { value: inner, .. } = &value.kind {
                value = inner;
            }
            let is_default = match &value.kind {
                ExprKind::Literal(_) => true,
                ExprKind::Sequence(items) | ExprKind::Other(items) => *declares && items.is_empty(),
                ExprKind::Map(entries) => *declares && entries.is_empty(),
                ExprKind::Unary { operand, .. } => *declares && operand.is_literal(),
                ExprKind::New { args, .. } => *declares && args.is_empty(),
                _ => false,
            };
            if is_default
                || variable.reads == 0
                || variable.name.starts_with('_')
                || !self.is_plain_value_or_managed(variable)
            {
                continue;
            }
            self.report("dead-store", store.span, &[("name", &variable.name)]);
        }
    }

    fn is_plain_value_or_managed(&self, variable: &Variable) -> bool {
        self.is(&[Language::Rust, Language::Go]) || self.is_plain_value(variable)
    }

    /// The name may refer to something else by now: `pager = get_pager()` inside `pager`.
    fn is_reassigned(&self, name: &str) -> bool {
        let mut found = false;
        for body in self.module.functions.iter().filter_map(|f| f.body.as_deref()) {
            walk(body, &mut |item| {
                found |= match item {
                    Item::Expr(Expr { kind: ExprKind::Assign { target, .. }, .. }) => {
                        target.as_name().is_some_and(|n| **n == *name)
                    }
                    Item::Stmt(Stmt { kind: StmtKind::Let { bindings, .. }, .. }) => {
                        bindings.iter().any(|b| *b.name == *name)
                    }
                    _ => false,
                };
            });
        }
        found
    }

    fn infinite_recursion(&mut self, id: FunctionId, cfg: &Cfg) {
        let function = &self.module.functions[id as usize];
        if !self.enabled.contains_key("infinite-recursion") || id == 0 || function.kind == FunctionKind::Constructor {
            return;
        }
        // Overloads delegate to each other.
        if let Some(owner) = function.owner {
            let same_name = self.module.types[owner as usize]
                .methods
                .iter()
                .filter(|m| self.module.functions[**m as usize].name == function.name);
            if same_name.count() != 1 {
                return;
            }
        }
        let parameters = function.params.iter().filter(|p| !p.receiver).count();
        let calls_itself = |op: &Op| {
            let mut found = None;
            let mut check = |e: &Expr| {
                if let ExprKind::Call { callee, args } = &e.kind
                    && args.len() == parameters
                    && !matches!(&callee.kind, ExprKind::Member { object, .. } if object.as_name().is_some_and(|n| &**n == "super"))
                    && match self.input.context.callee(callee, id) {
                        Callee::Local(target) => target == id,
                        Callee::SelfMethod(name) => function.owner.is_some() && name == function.name,
                        _ => false,
                    }
                {
                    found = Some(e.span);
                }
            };
            match op {
                Op::Eval(e) | Op::Return(Some(e)) => always_evaluated(e, &mut check),
                Op::Let { init: Some(e), .. } => always_evaluated(e, &mut check),
                _ => {}
            }
            found
        };
        let recursive: Vec<Option<Span>> =
            cfg.blocks.iter().map(|b| b.ops.iter().find_map(|(op, _)| calls_itself(op))).collect();
        if recursive.iter().all(Option::is_none) {
            return;
        }
        let reaches_exit = |blocked: bool| {
            let mut seen = vec![false; cfg.blocks.len()];
            let mut stack = vec![cfg.entry];
            while let Some(block) = stack.pop() {
                if std::mem::replace(&mut seen[block], true) || (blocked && recursive[block].is_some()) {
                    continue;
                }
                stack.extend(cfg.blocks[block].succs.iter().map(|(s, _)| *s));
            }
            seen[cfg.exit]
        };
        if reaches_exit(false) && !reaches_exit(true) && !self.is_reassigned(&function.name) {
            let name = qualified_name(self.module, id);
            let span = recursive.iter().flatten().next().copied().unwrap_or(function.name_span);
            self.report("infinite-recursion", span, &[("name", &name)]);
        }
    }
}

/// Visits the parts of an expression that every evaluation executes.
fn always_evaluated<'e>(expr: &'e Expr, f: &mut dyn FnMut(&'e Expr)) {
    f(expr);
    match &expr.kind {
        ExprKind::Binary { op: BinaryOp::And | BinaryOp::Or | BinaryOp::Coalesce, left, .. } => {
            always_evaluated(left, f)
        }
        ExprKind::Conditional { cond, .. } => always_evaluated(cond, f),
        // Generators and unknown constructs may not evaluate their parts.
        ExprKind::Comprehension { .. } | ExprKind::Block(_) | ExprKind::Other(_) => {}
        _ => visit::children(expr, &mut |child| always_evaluated(child, f)),
    }
}

/// Evaluating the expression twice may give different results.
fn has_effects(expr: &Expr) -> bool {
    let mut found = false;
    visit::walk_expr(expr, &mut |e| {
        found |= matches!(
            e.kind,
            ExprKind::Call { .. }
                | ExprKind::New { .. }
                | ExprKind::Assign { .. }
                | ExprKind::Bind { .. }
                | ExprKind::Lambda(_)
                | ExprKind::Block(_)
                | ExprKind::Unary { op: UnaryOp::Step, .. }
        ) || matches!(&e.kind, ExprKind::Other(_));
    });
    found
}

/// The function changes the parameter or hands it out, so that callers can.
fn shares_value(var: VarId, body: &[Stmt]) -> bool {
    const MUTATORS: &[&str] = &[
        "append",
        "extend",
        "insert",
        "remove",
        "pop",
        "clear",
        "update",
        "setdefault",
        "add",
        "discard",
        "sort",
        "reverse",
        "popitem",
    ];
    let is_param = |e: &Expr| matches!(&e.kind, ExprKind::Name(_, Some(v)) if *v == var);
    let mut found = false;
    walk(body, &mut |item| {
        found |= match item {
            Item::Stmt(Stmt { kind: StmtKind::Return(Some(value)), .. }) => is_param(value),
            Item::Expr(e) => match &e.kind {
                ExprKind::Call { callee, .. } => {
                    matches!(&callee.kind, ExprKind::Member { object, property } if is_param(object) && MUTATORS.contains(&&**property))
                }
                ExprKind::Assign { target, value, op } => {
                    let writes_element = matches!(&target.kind, ExprKind::Index { object, .. } if is_param(object));
                    let stores = matches!(target.kind, ExprKind::Member { .. }) && is_param(value);
                    writes_element || stores || (op.is_some() && is_param(target))
                }
                _ => false,
            },
            _ => false,
        };
    });
    found
}

fn is_kotlin_operator(name: &str) -> bool {
    matches!(
        name,
        "getValue"
            | "setValue"
            | "provideDelegate"
            | "invoke"
            | "plus"
            | "minus"
            | "times"
            | "div"
            | "rem"
            | "plusAssign"
            | "minusAssign"
            | "get"
            | "set"
            | "contains"
            | "iterator"
            | "next"
            | "hasNext"
            | "compareTo"
            | "rangeTo"
            | "not"
            | "unaryMinus"
            | "inc"
            | "dec"
    ) || name.starts_with("component")
}

fn shorten(text: &str) -> String {
    match text.char_indices().nth(60) {
        Some((cut, _)) => format!("{}...", &text[..cut]),
        None => text.to_string(),
    }
}
