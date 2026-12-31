//! Lowering shared by all languages.
//!
//! Tree-sitter grammars agree on many node and field names (`if_statement` with
//! `condition`/`consequence`/`alternative`, for example). This module handles the union of
//! those conventions. Node kinds whose meaning differs between grammars are intercepted by
//! the language frontends before they get here.

use crate::Frontend;
use codeforge_core::{Language, Name, Span};
use codeforge_ir::*;
use tree_sitter::Node;

/// Nesting limit. Deeper code is flattened to its identifiers instead of overflowing the stack.
const MAX_DEPTH: u32 = 400;

/// What happens to the last expression of a block.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Tail {
    Discard,
    Return,
}

pub struct Lowerer<'s> {
    pub src: &'s str,
    pub lang: Language,
    frontend: &'static dyn Frontend,
    pub module: Module,
    functions: Vec<FunctionId>,
    pub types: Vec<TypeId>,
    /// Receivers of enclosing C# `a?.b` expressions.
    pub conditional_receivers: Vec<Expr>,
    /// Inside `import type` or `if TYPE_CHECKING:`.
    pub type_only: bool,
    depth: u32,
}

/// Named children without comments.
pub fn named<'t>(node: Node<'t>) -> Vec<Node<'t>> {
    let mut cursor = node.walk();
    node.named_children(&mut cursor).filter(|n| !n.is_extra() && !n.kind().ends_with("comment")).collect()
}

pub fn child_of_kind<'t>(node: Node<'t>, kinds: &[&str]) -> Option<Node<'t>> {
    let mut cursor = node.walk();
    node.children(&mut cursor).find(|n| kinds.contains(&n.kind()))
}

pub fn fields<'t>(node: Node<'t>, name: &str) -> Vec<Node<'t>> {
    let mut cursor = node.walk();
    node.children_by_field_name(name, &mut cursor).filter(|n| n.is_named()).collect()
}

fn first_field<'t>(node: Node<'t>, names: &[&str]) -> Option<Node<'t>> {
    names.iter().find_map(|n| node.child_by_field_name(n))
}

pub fn span(node: Node) -> Span {
    Span::new(node.start_byte(), node.end_byte())
}

impl<'s> Lowerer<'s> {
    pub fn new(frontend: &'static dyn Frontend, src: &'s str) -> Self {
        let module = Module {
            language: frontend.language(),
            namespace: None,
            imports: Vec::new(),
            types: Vec::new(),
            functions: Vec::new(),
            variables: Vec::new(),
            syntax_errors: Vec::new(),
        };
        Lowerer {
            src,
            lang: frontend.language(),
            frontend,
            module,
            functions: Vec::new(),
            types: Vec::new(),
            conditional_receivers: Vec::new(),
            type_only: false,
            depth: 0,
        }
    }

    pub fn run(mut self, root: Node) -> Module {
        self.module.syntax_errors = crate::syntax_errors(root);
        let init = self.begin_function("<module>".into(), FunctionKind::ModuleInit, root, None);
        let mut body = Vec::new();
        if self.frontend.has_ir() {
            for child in named(root) {
                self.stmt(child, &mut body);
            }
        }
        self.end_function(init, Some(body));
        self.module
    }

    // ---- text helpers -------------------------------------------------------------------

    pub fn text(&self, node: Node) -> &'s str {
        self.src.get(node.byte_range()).unwrap_or("")
    }

    pub fn name(&self, node: Node) -> Name {
        let text = self.text(node);
        // The sigil of PHP variables. In JavaScript `$` is a letter.
        if self.lang == Language::Php { text.trim_start_matches('$').into() } else { text.into() }
    }

    /// Type or path text with whitespace collapsed.
    pub fn type_text(&self, node: Node) -> Name {
        let text = self.text(node).trim_start_matches(':');
        text.split_whitespace().collect::<Vec<_>>().join(" ").into()
    }

    fn operator(&self, node: Node) -> &'s str {
        if let Some(op) = node.child_by_field_name("operator") {
            return self.text(op);
        }
        let mut cursor = node.walk();
        node.children(&mut cursor).find(|n| !n.is_named()).map_or("", |n| self.text(n))
    }

    /// Whether an import found here is not executed when the file is loaded.
    pub fn deferred(&self) -> bool {
        self.type_only || self.functions.len() > 1
    }

    // ---- functions and types ------------------------------------------------------------

    pub fn begin_function(
        &mut self,
        name: Name,
        kind: FunctionKind,
        node: Node,
        name_node: Option<Node>,
    ) -> FunctionId {
        let id = self.module.functions.len() as FunctionId;
        self.module.functions.push(Function {
            name,
            kind,
            owner: match kind {
                FunctionKind::Method | FunctionKind::Constructor => self.types.last().copied(),
                _ => None,
            },
            parent: self.functions.last().copied(),
            params: Vec::new(),
            return_type: None,
            annotations: Vec::new(),
            modifiers: Modifiers::default(),
            body: None,
            span: span(node),
            name_span: name_node.map_or_else(|| Span::new(node.start_byte(), node.start_byte()), span),
        });
        if let Some(owner) = self.module.functions[id as usize].owner {
            self.module.types[owner as usize].methods.push(id);
        }
        self.functions.push(id);
        id
    }

    pub fn end_function(&mut self, id: FunctionId, body: Option<Vec<Stmt>>) {
        let popped = self.functions.pop();
        debug_assert_eq!(popped, Some(id));
        self.module.functions[id as usize].body = body;
    }

    pub fn function_mut(&mut self, id: FunctionId) -> &mut Function {
        &mut self.module.functions[id as usize]
    }

    pub fn begin_type(&mut self, name: Name, kind: TypeKind, node: Node, name_node: Option<Node>) -> TypeId {
        let id = self.module.types.len() as TypeId;
        self.module.types.push(TypeDecl {
            name,
            kind,
            supertypes: Vec::new(),
            fields: Vec::new(),
            methods: Vec::new(),
            annotations: Vec::new(),
            modifiers: Modifiers::default(),
            outer: self.types.last().copied(),
            span: span(node),
            name_span: name_node.map_or_else(|| span(node), span),
        });
        self.types.push(id);
        id
    }

    pub fn end_type(&mut self) {
        self.types.pop();
    }

    pub fn type_mut(&mut self, id: TypeId) -> &mut TypeDecl {
        &mut self.module.types[id as usize]
    }

    /// Wraps a function-like node with parameters and a body into a lambda expression.
    pub fn lambda(&mut self, node: Node, params: Vec<Node>, body: Option<Node>) -> Expr {
        let id = self.begin_function("<lambda>".into(), FunctionKind::Lambda, node, None);
        let params = params.into_iter().flat_map(|p| self.param(p)).collect();
        self.function_mut(id).params = params;
        self.function_mut(id).modifiers.is_async = self.text(node).starts_with("async");
        let body = body.map(|b| self.body(b, Tail::Return));
        self.end_function(id, Some(body.unwrap_or_default()));
        Expr::new(ExprKind::Lambda(id), span(node))
    }

    /// Gives an anonymous function the name of the variable or property it is stored in.
    pub fn name_lambda(&mut self, value: &Expr, name: &Name, name_span: Span) {
        if let ExprKind::Lambda(id) = value.kind {
            let function = self.function_mut(id);
            if &*function.name == "<lambda>" {
                function.name = name.clone();
                function.name_span = name_span;
            }
        }
    }

    /// Default parameter lowering; frontends override node kinds with a different shape.
    pub fn param(&mut self, node: Node) -> Vec<Param> {
        match node.kind() {
            // Go: `a, b string`
            "parameter_declaration" | "variadic_parameter_declaration" if self.lang == Language::Go => {
                let ty = node.child_by_field_name("type").map(|t| self.type_text(t));
                let variadic = node.kind().starts_with("variadic");
                return fields(node, "name")
                    .into_iter()
                    .map(|n| Param {
                        bindings: vec![self.binding(n, ty.clone())],
                        ty: ty.clone(),
                        default: None,
                        annotations: Vec::new(),
                        variadic,
                        receiver: false,
                        span: span(n),
                    })
                    .collect();
            }
            "parameter_declaration" | "optional_parameter_declaration" => {
                let Some(declarator) = node.child_by_field_name("declarator") else { return Vec::new() };
                let ty = node.child_by_field_name("type").map(|t| self.type_text(t));
                let ty = ty.map(|t| crate::c_family::declared_type(self, &t, declarator));
                let Some(name) = crate::c_family::declarator_name(declarator) else { return Vec::new() };
                let default = node.child_by_field_name("default_value").map(|d| self.expr(d));
                return vec![Param {
                    bindings: vec![self.binding(name, ty.clone())],
                    ty,
                    default,
                    annotations: Vec::new(),
                    variadic: false,
                    receiver: false,
                    span: span(node),
                }];
            }
            "variadic_parameter" if matches!(self.lang, Language::C | Language::Cpp) => return Vec::new(),
            "keyword_separator" | "positional_separator" | "vararg_expression" | "attribute_list" => return Vec::new(),
            _ => {}
        }
        let is_plain = matches!(
            node.kind(),
            "identifier" | "object_pattern" | "array_pattern" | "variable_name" | "tuple_pattern" | "_"
        );
        let pattern = if is_plain { Some(node) } else { first_field(node, &["pattern", "name", "left"]) };
        let pattern = pattern.or_else(|| {
            named(node).into_iter().find(|n| {
                matches!(n.kind(), "identifier" | "variable_declarator" | "variable_name" | "implicit_parameter")
            })
        });
        let ty = node.child_by_field_name("type").map(|t| self.type_text(t));
        let Some(pattern) = pattern else {
            // C# `x => ...`
            if node.kind() == "implicit_parameter" {
                return vec![Param {
                    bindings: vec![self.binding(node, None)],
                    ty: None,
                    default: None,
                    annotations: Vec::new(),
                    variadic: false,
                    receiver: false,
                    span: span(node),
                }];
            }
            return Vec::new();
        };
        let mut bindings = self.pattern_bindings(pattern);
        if let [only] = bindings.as_mut_slice() {
            only.ty = only.ty.take().or_else(|| ty.clone());
        }
        let default = first_field(node, &["value", "default_value", "right"]).map(|d| self.expr(d));
        let annotations = self.annotations(node);
        vec![Param {
            bindings,
            ty,
            default,
            annotations,
            variadic: node.kind().contains("spread")
                || node.kind().contains("variadic")
                || node.kind().contains("splat")
                || pattern.kind() == "rest_pattern",
            receiver: false,
            span: span(node),
        }]
    }

    pub fn binding(&self, node: Node, ty: Option<Name>) -> Binding {
        Binding { name: self.name(node), ty, var: None, span: span(node) }
    }

    /// Names bound by a (possibly nested) pattern.
    pub fn pattern_bindings(&mut self, node: Node) -> Vec<Binding> {
        let mut out = Vec::new();
        self.collect_bindings(node, &mut out);
        out
    }

    fn collect_bindings(&mut self, node: Node, out: &mut Vec<Binding>) {
        match node.kind() {
            "identifier"
            | "shorthand_property_identifier_pattern"
            | "variable_name"
            | "shorthand_field_identifier"
            | "blank_identifier"
            | "implicit_parameter" => {
                let text = self.text(node);
                // Rust patterns also contain constants and enum variants (`None`, `MAX`).
                let is_constant = self.lang == Language::Rust && text.starts_with(|c: char| c.is_ascii_uppercase());
                if text != "_" && !is_constant {
                    out.push(self.binding(node, None));
                }
            }
            "pair_pattern" => {
                if let Some(value) = node.child_by_field_name("value") {
                    self.collect_bindings(value, out);
                }
            }
            "assignment_pattern" | "object_assignment_pattern" => {
                if let Some(left) = node.child_by_field_name("left") {
                    self.collect_bindings(left, out);
                }
            }
            "variable_declarator" => {
                if let Some(name) = node.child_by_field_name("name") {
                    self.collect_bindings(name, out);
                }
            }
            "field_pattern" => match node.child_by_field_name("pattern") {
                Some(pattern) => self.collect_bindings(pattern, out),
                None => {
                    if let Some(name) = node.child_by_field_name("name") {
                        out.push(self.binding(name, None));
                    }
                }
            },
            "tuple_struct_pattern" | "struct_pattern" => {
                let ty = node.child_by_field_name("type");
                for child in named(node).into_iter().filter(|c| Some(*c) != ty) {
                    self.collect_bindings(child, out);
                }
            }
            // Patterns that only compare.
            "attribute"
            | "subscript"
            | "member_expression"
            | "subscript_expression"
            | "scoped_identifier"
            | "dotted_name"
            | "string"
            | "integer"
            | "type"
            | "class_pattern_name"
            | "user_type"
            | "constant_pattern" => {}
            _ => {
                for child in named(node) {
                    self.collect_bindings(child, out);
                }
            }
        }
    }

    /// Annotations, decorators and attributes attached to `node`, directly or in `modifiers`.
    pub fn annotations(&mut self, node: Node) -> Vec<Annotation> {
        let mut out = Vec::new();
        for child in named(node) {
            match child.kind() {
                "modifiers" | "attribute_list" | "attribute_group" | "parameter_modifiers" | "attribute_item" => {
                    out.extend(self.annotations(child));
                }
                "marker_annotation" | "annotation" | "decorator" | "attribute"
                    if !matches!(node.kind(), "attribute_expression") =>
                {
                    let annotation = self.annotation(child);
                    out.push(annotation);
                }
                _ => {}
            }
        }
        out
    }

    pub fn annotation(&mut self, node: Node) -> Annotation {
        let children = named(node);
        // Python and TypeScript decorators, Kotlin constructor-style annotations wrap a call.
        let inner = match children.first() {
            Some(first) if matches!(first.kind(), "call" | "call_expression" | "constructor_invocation") => *first,
            _ => node,
        };
        let name_node = first_field(inner, &["name", "function"]).or_else(|| named(inner).first().copied());
        let args = first_field(inner, &["arguments", "parameters"]).or_else(|| {
            named(inner)
                .into_iter()
                .find(|n| matches!(n.kind(), "value_arguments" | "attribute_argument_list" | "token_tree"))
        });
        Annotation {
            name: name_node.map_or_else(|| "".into(), |n| self.type_text(n)),
            args: args.map(|a| self.args(a)).unwrap_or_default(),
            span: span(node),
        }
    }

    // ---- statements ---------------------------------------------------------------------

    /// Lowers a function body: a block, or a single expression that is the result.
    pub fn body(&mut self, node: Node, tail: Tail) -> Vec<Stmt> {
        if is_block(node.kind()) || node.kind().ends_with("_statement") {
            return self.block_tail(node, tail);
        }
        if node.kind() == "arrow_expression_clause" {
            let inner = named(node).into_iter().next();
            return inner.map(|n| self.body(n, tail)).unwrap_or_default();
        }
        let value = self.expr(node);
        let kind = if tail == Tail::Return { StmtKind::Return(Some(value)) } else { StmtKind::Expr(value) };
        vec![Stmt { kind, span: span(node) }]
    }

    pub fn block(&mut self, node: Node) -> Vec<Stmt> {
        self.block_tail(node, Tail::Discard)
    }

    /// Lowers a block. With [`Tail::Return`], languages whose blocks yield their last
    /// expression turn that expression into a return, also inside branches.
    pub fn block_tail(&mut self, node: Node, tail: Tail) -> Vec<Stmt> {
        let mut out = Vec::new();
        if !is_block(node.kind()) {
            self.stmt(node, &mut out);
        } else {
            let mut children = named(node);
            // Go wraps the statements of a block in a list node.
            if let [only] = children.as_slice()
                && only.kind() == "statement_list"
            {
                children = named(*only);
            }
            for child in children {
                self.stmt(child, &mut out);
            }
        }
        let yields_last = matches!(self.lang, Language::Rust | Language::Kotlin);
        if tail == Tail::Return && yields_last {
            return_tail(&mut out, self.src, self.lang);
        }
        out
    }

    fn opt_block(&mut self, node: Option<Node>) -> Vec<Stmt> {
        node.map(|n| self.block(n)).unwrap_or_default()
    }

    pub fn push(&self, out: &mut Vec<Stmt>, kind: StmtKind, node: Node) {
        let stmt = Stmt { kind, span: span(node) };
        // Rust puts the label inside of the loop or block: `'outer: loop { }`
        let label = child_of_kind(node, &["label"]).filter(|_| self.lang == Language::Rust);
        match (label, &stmt.kind) {
            (Some(label), StmtKind::Loop(_) | StmtKind::Block(_)) => {
                out.push(Stmt { span: stmt.span, kind: StmtKind::Labeled(self.name(label), Box::new(stmt)) });
            }
            _ => out.push(stmt),
        }
    }

    pub fn stmt(&mut self, node: Node, out: &mut Vec<Stmt>) {
        if node.is_extra() || node.kind().ends_with("comment") {
            return;
        }
        if self.depth >= MAX_DEPTH {
            let flat = self.flatten(node);
            self.push(out, StmtKind::Expr(flat), node);
            return;
        }
        self.depth += 1;
        if !self.frontend.statement(self, node, out) {
            self.shared_stmt(node, out);
        }
        self.depth -= 1;
    }

    fn shared_stmt(&mut self, node: Node, out: &mut Vec<Stmt>) {
        let field = |name: &str| node.child_by_field_name(name);
        match node.kind() {
            "expression_statement" => {
                for child in named(node) {
                    self.stmt(child, out);
                }
            }
            "empty_statement" | "pass_statement" | ";" | "ERROR" | "php_tag" | "text" | "hash_bang_line" => {}
            kind if is_block(kind) => {
                let body = self.block(node);
                self.push(out, StmtKind::Block(body), node);
            }

            "if_statement" | "if_expression" | "elif_clause" | "else_if_clause" | "elseif_statement" => {
                self.if_stmt(node, out);
            }

            "while_statement" | "while_expression" => {
                let cond = field("condition").map(|c| self.expr(c));
                let body = first_field(node, &["body"]).or_else(|| named(node).into_iter().nth(1));
                let body = self.opt_block(body);
                let otherwise = field("alternative").map(|a| self.else_body(a)).unwrap_or_default();
                self.push(
                    out,
                    StmtKind::Loop(Box::new(Loop { otherwise, ..simple_loop(LoopKind::While, cond, body) })),
                    node,
                );
            }
            "do_statement" | "do_while_statement" => {
                let body = field("body").or_else(|| named(node).into_iter().find(|n| is_block(n.kind())));
                let body = self.opt_block(body);
                match field("condition") {
                    Some(cond) => {
                        let cond = self.expr(cond);
                        self.push(
                            out,
                            StmtKind::Loop(Box::new(simple_loop(LoopKind::DoWhile, Some(cond), body))),
                            node,
                        );
                    }
                    // Lua `do ... end`
                    None => self.push(out, StmtKind::Block(body), node),
                }
            }
            "loop_expression" => {
                let body = self.opt_block(field("body"));
                self.push(out, StmtKind::Loop(Box::new(simple_loop(LoopKind::While, None, body))), node);
            }
            "for_statement" => {
                let mut init = Vec::new();
                if let Some(n) = first_field(node, &["init", "initializer", "initialize"]) {
                    self.stmt(n, &mut init);
                }
                let cond = field("condition").filter(|n| n.is_named()).map(|c| self.expr(c));
                let update = ["update", "increment"].iter().flat_map(|f| fields(node, f)).collect::<Vec<_>>();
                let update = update.into_iter().map(|u| self.expr(u)).collect();
                let body = self.opt_block(field("body"));
                let l = Loop { init, update, ..simple_loop(LoopKind::For, cond, body) };
                self.push(out, StmtKind::Loop(Box::new(l)), node);
            }
            "enhanced_for_statement"
            | "for_in_statement"
            | "for_range_loop"
            | "foreach_statement"
            | "for_expression" => {
                let pattern = first_field(node, &["name", "left", "declarator", "pattern"]);
                let iterable = first_field(node, &["value", "right"]);
                let mut bindings = pattern.map(|p| self.pattern_bindings(p)).unwrap_or_default();
                let ty = field("type").map(|t| self.type_text(t));
                if let [only] = bindings.as_mut_slice() {
                    only.ty = ty;
                }
                // JavaScript `for (x of y)` without `let` assigns an existing variable.
                let reuses_bindings = node.kind() == "for_in_statement" && field("kind").is_none();
                let iterable = iterable.map(|i| self.expr(i));
                let body = self.opt_block(field("body"));
                let l = Loop { bindings, iterable, reuses_bindings, ..simple_loop(LoopKind::ForEach, None, body) };
                self.push(out, StmtKind::Loop(Box::new(l)), node);
            }

            "return_statement" | "return_expression" => {
                let value = named(node).into_iter().find(|n| field("label") != Some(*n));
                let value = value.map(|v| self.expr(v));
                self.push(out, StmtKind::Return(value), node);
            }
            "throw_statement" | "throw_expression" | "raise_statement" => {
                let value = named(node).into_iter().next().map(|v| self.expr(v));
                self.push(out, StmtKind::Throw(value), node);
            }
            "break_statement" | "break_expression" => {
                let mut label = None;
                for child in named(node) {
                    // Rust `break value`
                    if self.lang == Language::Rust && child.kind() != "label" {
                        let value = self.expr(child);
                        self.push(out, StmtKind::Expr(value), child);
                    } else {
                        label = Some(self.name(child));
                    }
                }
                self.push(out, StmtKind::Break(label), node);
            }
            "continue_statement" | "continue_expression" => {
                let label = named(node).into_iter().next().map(|l| self.name(l));
                self.push(out, StmtKind::Continue(label), node);
            }
            "goto_statement" => {
                if let Some(label) = named(node).into_iter().next() {
                    let label = self.name(label);
                    self.push(out, StmtKind::Goto(label), node);
                }
            }
            "labeled_statement" | "label_statement" => {
                let children = named(node);
                let label = children.first().map_or_else(|| "".into(), |l| self.name(*l));
                let mut inner = Vec::new();
                if let Some(body) = children.get(1) {
                    self.stmt(*body, &mut inner);
                }
                let inner = match inner.len() {
                    1 => inner.remove(0),
                    _ => Stmt { kind: StmtKind::Block(inner), span: span(node) },
                };
                self.push(out, StmtKind::Labeled(label, Box::new(inner)), node);
            }

            "try_statement" | "try_with_resources_statement" => self.try_stmt(node, out),
            "switch_statement" => self.switch_stmt(node, out),

            // Bodies guarded by a lock, `checked`, `unsafe`: the guard is evaluated, then the block.
            "synchronized_statement"
            | "lock_statement"
            | "checked_statement"
            | "unsafe_statement"
            | "fixed_statement"
            | "unsafe_block" => {
                for child in named(node) {
                    if is_block(child.kind()) {
                        let body = self.block(child);
                        self.push(out, StmtKind::Block(body), child);
                    } else {
                        self.stmt(child, out);
                    }
                }
            }
            "assert_statement" => {
                let args = named(node).into_iter().map(|n| Arg { name: None, value: self.expr(n) }).collect();
                let call = self.call_named("assert", args, node);
                self.push(out, StmtKind::Expr(call), node);
            }
            "yield_statement" => {
                // Java `yield`, C# `yield return`
                if let Some(value) = named(node).into_iter().next() {
                    let value = self.expr(value);
                    self.push(out, StmtKind::Expr(value), node);
                }
                if self.lang == Language::Java {
                    self.push(out, StmtKind::Break(None), node);
                }
            }
            _ => {
                let expr = self.expr(node);
                // Control flow in expression clothing (`match`, `if`) becomes a real statement.
                if let ExprKind::Block(body) = expr.kind {
                    out.extend(body);
                } else {
                    self.push(out, StmtKind::Expr(expr), node);
                }
            }
        }
    }

    fn if_stmt(&mut self, node: Node, out: &mut Vec<Stmt>) {
        let mut prefix = Vec::new();
        if let Some(init) = node.child_by_field_name("initializer") {
            self.stmt(init, &mut prefix);
        }
        let mut cond_node = node.child_by_field_name("condition");
        // C++ `if (auto it = f(); it)`
        if let Some(clause) = cond_node.filter(|c| c.kind() == "condition_clause") {
            if let Some(init) = clause.child_by_field_name("initializer") {
                for child in named(init) {
                    self.stmt(child, &mut prefix);
                }
            }
            cond_node = clause.child_by_field_name("value");
        }
        let cond = cond_node.map_or_else(|| Expr::new(ExprKind::Other(vec![]), span(node)), |c| self.expr(c));
        let then = self.opt_block(first_field(node, &["consequence", "body"]));

        let mut alternatives = fields(node, "alternative");
        let mut otherwise = None;
        // Python, PHP and Lua list `elif` branches flat; nest them from the back.
        while let Some(alternative) = alternatives.pop() {
            if matches!(alternative.kind(), "elif_clause" | "else_if_clause" | "elseif_statement") {
                let cond = alternative.child_by_field_name("condition").map(|c| self.expr(c));
                let cond = cond.unwrap_or_else(|| Expr::new(ExprKind::Other(vec![]), span(alternative)));
                let body = self.opt_block(first_field(alternative, &["consequence", "body"]));
                let kind = StmtKind::If { cond, then: body, otherwise };
                otherwise = Some(vec![Stmt { kind, span: span(alternative) }]);
            } else {
                otherwise = Some(self.else_body(alternative));
            }
        }
        let stmt = Stmt { kind: StmtKind::If { cond, then, otherwise }, span: span(node) };
        if prefix.is_empty() {
            out.push(stmt);
        } else {
            prefix.push(stmt);
            self.push(out, StmtKind::Block(prefix), node);
        }
    }

    pub fn else_body(&mut self, node: Node) -> Vec<Stmt> {
        if !matches!(node.kind(), "else_clause" | "else_statement") {
            return self.block(node);
        }
        match node.child_by_field_name("body").or_else(|| named(node).into_iter().next()) {
            Some(body) => self.block(body),
            None => Vec::new(),
        }
    }

    fn try_stmt(&mut self, node: Node, out: &mut Vec<Stmt>) {
        let mut result = Try { resources: vec![], body: vec![], catches: vec![], otherwise: vec![], finally: None };
        if let Some(resources) = node.child_by_field_name("resources") {
            for resource in named(resources) {
                let value = resource.child_by_field_name("value").map(|v| self.expr(v));
                let ty = resource.child_by_field_name("type").map(|t| self.type_text(t));
                if let Some(name) = resource.child_by_field_name("name") {
                    let bindings = vec![self.binding(name, ty)];
                    let kind = StmtKind::Let {
                        bindings,
                        init: value,
                        destructure: false,
                        hoisted: false,
                        managed: true,
                        persistent: false,
                    };
                    self.push(&mut result.resources, kind, resource);
                }
            }
        }
        result.body = self.opt_block(node.child_by_field_name("body"));
        for child in named(node) {
            match child.kind() {
                "catch_clause" | "except_clause" | "except_group_clause" => {
                    let catch = self.catch(child);
                    result.catches.push(catch);
                }
                "finally_clause" => {
                    let body = child.child_by_field_name("body").or_else(|| named(child).into_iter().next());
                    result.finally = Some(self.opt_block(body));
                }
                "else_clause" => result.otherwise = self.else_body(child),
                _ => {}
            }
        }
        self.push(out, StmtKind::Try(Box::new(result)), node);
    }

    fn catch(&mut self, node: Node) -> Catch {
        let mut types = Vec::new();
        let mut binding = None;
        let mut body = node.child_by_field_name("body");
        for child in named(node) {
            match child.kind() {
                // Java
                "catch_formal_parameter" => {
                    let names = child_of_kind(child, &["catch_type"]).map(named).unwrap_or_default();
                    types = names.into_iter().map(|t| self.type_text(t)).collect();
                    binding = child.child_by_field_name("name").map(|n| self.binding(n, types.first().cloned()));
                }
                // C#
                "catch_declaration" => {
                    types.extend(child.child_by_field_name("type").map(|t| self.type_text(t)));
                    binding = child.child_by_field_name("name").map(|n| self.binding(n, types.first().cloned()));
                }
                // C++
                "parameter_list" => {
                    if let Some(param) = named(child).into_iter().next() {
                        types.extend(param.child_by_field_name("type").map(|t| self.type_text(t)));
                        let name = param.child_by_field_name("declarator").and_then(crate::c_family::declarator_name);
                        binding = name.map(|n| self.binding(n, types.first().cloned()));
                    }
                }
                // PHP
                "type_list" => types = named(child).into_iter().map(|t| self.type_text(t)).collect(),
                "variable_name" => binding = Some(self.binding(child, types.first().cloned())),
                kind if is_block(kind) => body = body.or(Some(child)),
                // Python: `E`, `(E, F)`, `E as e`
                _ if node.kind().starts_with("except") => {
                    let mut value = child;
                    if child.kind() == "as_pattern" {
                        value = named(child)[0];
                        if let Some(alias) = child.child_by_field_name("alias") {
                            let target = named(alias).into_iter().next().unwrap_or(alias);
                            binding = Some(self.binding(target, None));
                        }
                    }
                    let list = if value.kind() == "tuple" { named(value) } else { vec![value] };
                    types = list.into_iter().map(|t| self.type_text(t)).collect();
                }
                _ => {}
            }
        }
        // JavaScript
        if let Some(param) = node.child_by_field_name("parameter") {
            binding = self.pattern_bindings(param).into_iter().next();
        }
        Catch { types, binding, body: self.opt_block(body), span: span(node) }
    }

    /// C, C++, JavaScript, C# and PHP `switch` statements.
    fn switch_stmt(&mut self, node: Node, out: &mut Vec<Stmt>) {
        let subject = first_field(node, &["condition", "value"]).map(|s| self.expr(s));
        let sections = node.child_by_field_name("body").map(named).unwrap_or_default();
        let mut cases = Vec::new();
        for section in sections {
            let is_case = matches!(
                section.kind(),
                "case_statement" | "switch_case" | "switch_default" | "default_statement" | "switch_section"
            );
            if !is_case {
                continue;
            }
            let value = section.child_by_field_name("value");
            let mut labels: Vec<Expr> = value.into_iter().map(|v| self.expr(v)).collect();
            let mut bindings = Vec::new();
            let mut body = Vec::new();
            for child in named(section).into_iter().filter(|c| Some(*c) != value) {
                if child.kind().ends_with("_pattern") || (child.kind() == "when_clause") {
                    if child.kind() == "constant_pattern" {
                        labels.extend(named(child).into_iter().map(|n| self.expr(n)).collect::<Vec<_>>());
                    } else {
                        labels.push(Expr::new(ExprKind::Other(vec![]), span(child)));
                        bindings.extend(child.child_by_field_name("name").map(|n| self.binding(n, None)));
                    }
                } else {
                    self.stmt(child, &mut body);
                }
            }
            let is_default = labels.is_empty();
            cases.push(Case {
                labels,
                is_default,
                guard: None,
                bindings,
                body,
                falls_through: true,
                span: span(section),
            });
        }
        self.push(out, StmtKind::Switch { subject, cases }, node);
    }

    // ---- expressions --------------------------------------------------------------------

    pub fn expr(&mut self, node: Node) -> Expr {
        if self.depth >= MAX_DEPTH {
            return self.flatten(node);
        }
        self.depth += 1;
        let result = match self.frontend.expression(self, node) {
            Some(expr) => expr,
            None => self.shared_expr(node),
        };
        self.depth -= 1;
        result
    }

    /// Non-recursive fallback that keeps the identifiers of a subtree.
    fn flatten(&self, node: Node) -> Expr {
        let mut names = Vec::new();
        let mut stack = vec![node];
        while let Some(n) = stack.pop() {
            if matches!(n.kind(), "identifier" | "variable_name") {
                names.push(Expr::new(ExprKind::Name(self.name(n), None), span(n)));
            } else {
                stack.extend(named(n));
            }
        }
        Expr::new(ExprKind::Other(names), span(node))
    }

    pub fn exprs(&mut self, nodes: Vec<Node>) -> Vec<Expr> {
        nodes.into_iter().map(|n| self.expr(n)).collect()
    }

    pub fn call_named(&self, name: &str, args: Vec<Arg>, node: Node) -> Expr {
        let callee = Box::new(Expr::new(ExprKind::Name(name.into(), None), span(node)));
        Expr::new(ExprKind::Call { callee, args }, span(node))
    }

    pub fn member(&mut self, object: Node, property: Node, node: Node) -> Expr {
        let object = Box::new(self.expr(object));
        Expr::new(ExprKind::Member { object, property: self.name(property) }, span(node))
    }

    /// Lowers an argument list, unwrapping the wrappers some grammars use.
    pub fn args(&mut self, node: Node) -> Vec<Arg> {
        if node.kind() == "token_tree" {
            return self.token_tree_args(node);
        }
        let mut out = Vec::new();
        for child in named(node) {
            match child.kind() {
                "keyword_argument" | "element_value_pair" => {
                    let name = first_field(child, &["name", "key"]).map(|n| self.name(n));
                    if let Some(value) = child.child_by_field_name("value") {
                        out.push(Arg { name, value: self.expr(value) });
                    }
                }
                "argument" | "value_argument" | "attribute_argument" => {
                    let children = named(child);
                    let Some(value) = children.last() else { continue };
                    let name = child.child_by_field_name("name").or_else(|| (children.len() > 1).then(|| children[0]));
                    let name = name.filter(|n| *n != *value && n.kind().ends_with("identifier") | (n.kind() == "name"));
                    out.push(Arg { name: name.map(|n| self.name(n)), value: self.expr(*value) });
                }
                _ => out.push(Arg { name: None, value: self.expr(child) }),
            }
        }
        out
    }

    /// Rust macro input is an unparsed token stream. Split it at top-level commas; an
    /// argument made of a single token keeps its precise form.
    fn token_tree_args(&mut self, node: Node) -> Vec<Arg> {
        let mut out = Vec::new();
        let mut current: Vec<Node> = Vec::new();
        let mut cursor = node.walk();
        let children: Vec<_> = node.children(&mut cursor).collect();
        let last = children.len().saturating_sub(1);
        for (i, child) in children.into_iter().enumerate() {
            if self.text(child) == "," || i == last {
                if let Some(arg) = self.token_run(&current) {
                    out.push(Arg { name: None, value: arg });
                }
                current.clear();
            } else if i > 0 && child.is_named() {
                current.push(child);
            }
        }
        out
    }

    fn token_run(&mut self, tokens: &[Node]) -> Option<Expr> {
        let (first, last) = (tokens.first()?, tokens.last()?);
        if tokens.len() == 1 && first.kind() != "token_tree" {
            return Some(self.expr(*first));
        }
        let mut items = Vec::new();
        for token in tokens {
            if token.kind() == "token_tree" {
                items.extend(self.token_tree_args(*token).into_iter().map(|a| a.value));
            } else {
                items.push(self.expr(*token));
            }
        }
        Some(Expr::new(ExprKind::Other(items), Span::new(first.start_byte(), last.end_byte())))
    }

    fn string(&mut self, node: Node) -> Expr {
        const CONTENT: &[&str] = &[
            "string_content",
            "string_fragment",
            "string_literal_content",
            "interpreted_string_literal_content",
            "raw_string_literal_content",
            "escape_sequence",
            "raw_string_content",
            "heredoc_body",
            "nowdoc_body",
            "character",
        ];
        const DELIMITERS: &[&str] =
            &["string_start", "string_end", "heredoc_start", "heredoc_end", "interpolation_start"];
        let mut children = named(node);
        if let Some(body) = children.iter().find(|n| n.kind() == "heredoc_body") {
            children = named(*body);
        }
        let mut parts: Vec<Expr> = Vec::new();
        let mut content = String::new();
        let mut content_start = None;
        let mut has_content_nodes = false;
        let literal = |text: &str, start: usize, end: usize| {
            Expr::new(ExprKind::Literal(Literal::Str(text.into())), Span::new(start, end))
        };
        for child in children {
            if DELIMITERS.contains(&child.kind()) {
                continue;
            }
            if CONTENT.contains(&child.kind()) || child.kind().ends_with("content") || child.kind() == "nowdoc_string" {
                has_content_nodes = true;
                content_start.get_or_insert(child.start_byte());
                content.push_str(self.text(child));
                continue;
            }
            if let Some(start) = content_start.take() {
                parts.push(literal(&std::mem::take(&mut content), start, child.start_byte()));
            }
            // Interpolations wrap one expression; PHP embeds expressions directly.
            let is_wrapper = matches!(child.kind(), "interpolation" | "template_substitution");
            let inner = child
                .child_by_field_name("expression")
                .or_else(|| named(child).into_iter().find(|n| is_wrapper && n.kind() != "interpolation_brace"));
            let value = self.expr(inner.unwrap_or(child));
            parts.push(value);
        }
        if parts.is_empty() {
            let text = if has_content_nodes { content.as_str() } else { strip_quotes(self.text(node)) };
            return literal(text, node.start_byte(), node.end_byte());
        }
        if let Some(start) = content_start {
            parts.push(literal(&content, start, node.end_byte()));
        }
        Expr::new(ExprKind::Template(parts), span(node))
    }

    fn assignment(&mut self, node: Node) -> Expr {
        let op = compound_operator(self.operator(node));
        let left = first_field(node, &["left", "name"]);
        let right = first_field(node, &["right", "value"]);
        let (Some(left), Some(right)) = (left, right) else {
            // Python `x: int` without a value
            return Expr::new(ExprKind::Other(vec![]), span(node));
        };
        let value = self.expr(right);
        let target = self.expr(left);
        if let ExprKind::Name(name, _) | ExprKind::Member { property: name, .. } = &target.kind {
            let name = name.clone();
            self.name_lambda(&value, &name, target.span);
        }
        Expr::new(ExprKind::Assign { target: Box::new(target), op, value: Box::new(value) }, span(node))
    }

    fn shared_expr(&mut self, node: Node) -> Expr {
        let at = span(node);
        let field = |names: &[&str]| first_field(node, names);
        let kind = match node.kind() {
            "identifier"
            | "type_identifier"
            | "field_identifier"
            | "property_identifier"
            | "name"
            | "variable_name"
            | "namespace_identifier"
            | "private_property_identifier"
            | "shorthand_property_identifier"
            | "simple_identifier"
            | "package_identifier"
            | "shorthand_field_identifier"
            | "relative_scope"
            | "predefined_type"
            | "primitive_type"
            | "generic_name"
            | "namespace_name"
            | "metavariable" => ExprKind::Name(self.name(node), None),
            "this" | "this_expression" => ExprKind::This,
            "super" | "super_expression" | "base" | "base_expression" => ExprKind::Name("super".into(), None),
            "self" => ExprKind::Name("self".into(), None),

            "string_literal"
            | "string"
            | "interpreted_string_literal"
            | "raw_string_literal"
            | "verbatim_string_literal"
            | "encapsed_string"
            | "heredoc"
            | "nowdoc"
            | "template_string"
            | "interpolated_string_expression"
            | "text_block"
            | "char_literal"
            | "character_literal"
            | "rune_literal"
            | "multiline_string_literal"
            | "system_lib_string" => {
                return self.string(node);
            }
            "concatenated_string" => {
                let parts = self.exprs(named(node));
                if parts.iter().all(|p| p.as_str().is_some()) {
                    let text: String = parts.iter().filter_map(|p| p.as_str()).collect();
                    ExprKind::Literal(Literal::Str(text.into()))
                } else {
                    ExprKind::Template(parts)
                }
            }
            "true" | "false" | "boolean_literal" | "boolean" => {
                ExprKind::Literal(Literal::Bool(self.text(node).eq_ignore_ascii_case("true")))
            }
            "null" | "null_literal" | "none" | "nil" | "undefined" | "nullptr" => ExprKind::Literal(Literal::Null),
            "decimal_integer_literal"
            | "hex_integer_literal"
            | "octal_integer_literal"
            | "binary_integer_literal"
            | "decimal_floating_point_literal"
            | "hex_floating_point_literal"
            | "number"
            | "integer"
            | "float"
            | "int_literal"
            | "float_literal"
            | "imaginary_literal"
            | "number_literal"
            | "integer_literal"
            | "real_literal"
            | "hex_literal"
            | "bin_literal"
            | "long_literal"
            | "unsigned_literal" => ExprKind::Literal(Literal::Num(self.text(node).into())),
            "regex" | "ellipsis" | "unit_expression" | "class_literal" => {
                ExprKind::Literal(Literal::Other(self.text(node).into()))
            }

            "parenthesized_expression" | "expression_statement" | "literal_element" | "arrow_expression_clause" => {
                match named(node).as_slice() {
                    [inner] => return self.expr(*inner),
                    many => ExprKind::Other(self.exprs(many.to_vec())),
                }
            }

            // Member access
            "field_access"
            | "attribute"
            | "member_expression"
            | "field_expression"
            | "selector_expression"
            | "member_access_expression"
            | "nullsafe_member_access_expression"
            | "scoped_property_access_expression"
            | "dot_index_expression"
            | "method_index_expression"
            | "scoped_identifier"
            | "qualified_identifier"
            | "scoped_type_identifier"
            | "qualified_name" => {
                let object = field(&[
                    "object",
                    "expression",
                    "operand",
                    "argument",
                    "value",
                    "table",
                    "scope",
                    "path",
                    "qualifier",
                ]);
                let property = field(&["field", "attribute", "property", "name", "method"]);
                match (object, property) {
                    (Some(object), Some(property)) => return self.member(object, property, node),
                    (None, Some(property)) => return self.expr(property),
                    _ => ExprKind::Name(self.type_text(node), None),
                }
            }
            "class_constant_access_expression" => match named(node).as_slice() {
                [object, property] => return self.member(*object, *property, node),
                _ => ExprKind::Other(vec![]),
            },
            "template_function" | "generic_function" => {
                return match field(&["name", "function"]) {
                    Some(name) => self.expr(name),
                    None => Expr::new(ExprKind::Other(vec![]), at),
                };
            }

            // Element access
            "array_access"
            | "subscript"
            | "subscript_expression"
            | "index_expression"
            | "element_access_expression"
            | "bracket_index_expression" => {
                let children = named(node);
                let object = field(&["array", "value", "object", "argument", "operand", "expression", "table"]);
                let object = object.or(children.first().copied());
                let index =
                    field(&["index", "subscript", "field"]).or_else(|| (children.len() > 1).then(|| children[1]));
                let (Some(object), Some(index)) = (object, index) else {
                    // PHP `$a[]`
                    return Expr::new(ExprKind::Other(self.exprs(children)), at);
                };
                let object = Box::new(self.expr(object));
                let index = if matches!(index.kind(), "bracketed_argument_list" | "subscript_argument_list") {
                    let mut args = self.args(index);
                    if args.is_empty() { Expr::new(ExprKind::Other(vec![]), at) } else { args.remove(0).value }
                } else {
                    self.expr(index)
                };
                ExprKind::Index { object, index: Box::new(index) }
            }
            "slice_expression" => {
                let mut parts = self.exprs(named(node));
                let object = Box::new(parts.remove(0));
                ExprKind::Index { object, index: Box::new(Expr::new(ExprKind::Other(parts), at)) }
            }

            // Calls
            "call_expression"
            | "call"
            | "invocation_expression"
            | "function_call_expression"
            | "function_call"
            | "constructor_invocation" => {
                let children = named(node);
                let callee = field(&["function", "name"]).or(children.first().copied());
                let args = field(&["arguments"]);
                let callee = callee.map_or_else(|| Expr::new(ExprKind::Other(vec![]), at), |c| self.expr(c));
                let args = match args {
                    // Tagged templates and Python generator arguments are a single operand.
                    Some(a) if matches!(a.kind(), "template_string" | "generator_expression") => {
                        vec![Arg { name: None, value: self.expr(a) }]
                    }
                    Some(a) => self.args(a),
                    None => Vec::new(),
                };
                ExprKind::Call { callee: Box::new(callee), args }
            }
            "method_invocation"
            | "member_call_expression"
            | "nullsafe_member_call_expression"
            | "scoped_call_expression" => {
                let name = field(&["name"]);
                let object = field(&["object", "scope"]);
                let callee = match (object, name) {
                    (Some(object), Some(name)) => {
                        let object = Box::new(self.expr(object));
                        let name_span = Span::new(node.start_byte(), name.end_byte());
                        Expr::new(ExprKind::Member { object, property: self.name(name) }, name_span)
                    }
                    (None, Some(name)) => self.expr(name),
                    _ => Expr::new(ExprKind::Other(vec![]), at),
                };
                let args = field(&["arguments"]).map(|a| self.args(a)).unwrap_or_default();
                ExprKind::Call { callee: Box::new(callee), args }
            }
            "macro_invocation" => {
                let name = field(&["macro"]).map(|m| self.type_text(m)).unwrap_or_else(|| "".into());
                let tree = child_of_kind(node, &["token_tree"]);
                let mut args = tree.map(|t| self.token_tree_args(t)).unwrap_or_default();
                args.extend(inline_format_args(&args));
                return self.call_named(&format!("{name}!"), args, node);
            }
            "object_creation_expression" | "new_expression" | "implicit_object_creation_expression" => {
                let children = named(node);
                let args_kinds = ["argument_list", "arguments"];
                let ty = field(&["type", "constructor"])
                    .or_else(|| children.iter().copied().find(|n| !args_kinds.contains(&n.kind())));
                let args =
                    field(&["arguments"]).or_else(|| children.iter().copied().find(|n| args_kinds.contains(&n.kind())));
                let ty = if node.kind().starts_with("implicit") { None } else { ty };
                let mut args = args.map(|a| self.args(a)).unwrap_or_default();
                if let Some(init) = field(&["initializer"]) {
                    for entry in named(init) {
                        let value = self.expr(entry);
                        match value.kind {
                            ExprKind::Assign { target, value, .. } => {
                                args.push(Arg { name: target.as_name().cloned(), value: *value })
                            }
                            _ => args.push(Arg { name: None, value }),
                        }
                    }
                }
                ExprKind::New { ty: ty.map_or_else(|| "?".into(), |t| self.type_text(t)), args }
            }

            // Operators
            "binary_expression" | "binary_operator" | "boolean_operator" | "infix_expression" => {
                let children = named(node);
                let left = field(&["left"]).or(children.first().copied());
                let right = field(&["right"]).or(children.last().copied());
                let (Some(left), Some(right)) = (left, right) else {
                    return Expr::new(ExprKind::Other(self.exprs(children)), at);
                };
                let op = binary_operator(self.operator(node));
                ExprKind::Binary { op, left: Box::new(self.expr(left)), right: Box::new(self.expr(right)) }
            }
            "comparison_operator" => {
                let operands = named(node);
                if let [left, right] = operands.as_slice() {
                    let op = binary_operator(self.operator(node));
                    ExprKind::Binary { op, left: Box::new(self.expr(*left)), right: Box::new(self.expr(*right)) }
                } else {
                    ExprKind::Other(self.exprs(operands))
                }
            }
            "unary_expression"
            | "not_operator"
            | "unary_operator"
            | "prefix_unary_expression"
            | "postfix_unary_expression"
            | "pointer_expression"
            | "update_expression"
            | "unary_op_expression"
            | "reference_expression"
            | "inc_statement"
            | "dec_statement" => {
                let children = named(node);
                let operand = field(&["operand", "argument", "value"]).or(children.last().copied());
                let Some(operand) = operand else { return Expr::new(ExprKind::Other(vec![]), at) };
                let op = match self.operator(node) {
                    "!" | "not" => UnaryOp::Not,
                    "-" => UnaryOp::Neg,
                    "++" | "--" => UnaryOp::Step,
                    "&" => UnaryOp::AddressOf,
                    "*" => UnaryOp::Deref,
                    _ => UnaryOp::Other,
                };
                ExprKind::Unary { op, operand: Box::new(self.expr(operand)) }
            }
            "assignment_expression"
            | "augmented_assignment_expression"
            | "compound_assignment_expr"
            | "assignment"
            | "augmented_assignment"
            | "reference_assignment_expression" => return self.assignment(node),

            "ternary_expression" | "conditional_expression" => {
                let parts = match (field(&["condition"]), field(&["alternative"])) {
                    (Some(cond), Some(otherwise)) => (cond, field(&["consequence", "body"]).unwrap_or(cond), otherwise),
                    _ => match named(node).as_slice() {
                        // Python: value if condition else other
                        [then, cond, otherwise] => (*cond, *then, *otherwise),
                        other => return Expr::new(ExprKind::Other(self.exprs(other.to_vec())), at),
                    },
                };
                ExprKind::Conditional {
                    cond: Box::new(self.expr(parts.0)),
                    then: Box::new(self.expr(parts.1)),
                    otherwise: Box::new(self.expr(parts.2)),
                }
            }

            "cast_expression"
            | "type_cast_expression"
            | "as_expression"
            | "satisfies_expression"
            | "type_assertion_expression"
            | "type_conversion_expression"
            | "non_null_expression" => {
                let children = named(node);
                let value = field(&["value", "operand", "left"]).or(children.first().copied());
                let ty =
                    field(&["type", "right"]).or_else(|| (children.len() > 1).then(|| children[children.len() - 1]));
                let Some(value) = value else { return Expr::new(ExprKind::Other(vec![]), at) };
                if node.kind() == "non_null_expression" {
                    return self.expr(value);
                }
                let ty = ty.map_or_else(|| "?".into(), |t| self.type_text(t));
                ExprKind::Cast { ty, value: Box::new(self.expr(value)) }
            }
            // Transparent wrappers
            "await_expression"
            | "await"
            | "try_expression"
            | "spread_element"
            | "list_splat"
            | "dictionary_splat"
            | "error_suppression_expression"
            | "variadic_unpacking"
            | "ref_expression"
            | "spread_expression"
            | "checked_expression"
            | "declaration_expression"
            | "array_element_initializer"
            | "clone_expression"
                if node.named_child_count() == 1 =>
            {
                return self.expr(named(node)[0]);
            }

            // Aggregates
            "expression_list" if named(node).len() == 1 => return self.expr(named(node)[0]),
            "array"
            | "list"
            | "tuple"
            | "set"
            | "array_initializer"
            | "initializer_list"
            | "array_expression"
            | "tuple_expression"
            | "expression_list"
            | "pattern_list"
            | "tuple_pattern"
            | "list_pattern"
            | "array_pattern"
            | "initializer_expression"
            | "list_literal"
            | "sequence_expression"
            | "collection_literal"
            | "implicit_array_creation_expression" => ExprKind::Sequence(self.exprs(named(node))),
            "array_creation_expression" => {
                // Java and C#: sizes and initialiser; PHP: elements, possibly keyed
                let children: Vec<_> =
                    named(node).into_iter().filter(|n| Some(*n) != node.child_by_field_name("type")).collect();
                if children.iter().any(|c| c.kind() == "array_element_initializer" && c.named_child_count() == 2) {
                    let mut entries = Vec::new();
                    for child in children {
                        let mut pair = self.exprs(named(child));
                        let value = pair.pop().unwrap_or_else(|| Expr::new(ExprKind::Other(vec![]), at));
                        let key = pair.pop().unwrap_or_else(|| Expr::new(ExprKind::Other(vec![]), at));
                        self.name_entry(&key, &value);
                        entries.push((key, value));
                    }
                    ExprKind::Map(entries)
                } else {
                    let skip = ["dimensions", "array_rank_specifier"];
                    let children = children.into_iter().filter(|n| !skip.contains(&n.kind())).collect();
                    ExprKind::Sequence(self.exprs(children))
                }
            }
            "object" | "dictionary" => {
                let mut entries = Vec::new();
                for child in named(node) {
                    match child.kind() {
                        "pair" => {
                            let key = child.child_by_field_name("key").map(|k| self.property_key(k));
                            let value = child.child_by_field_name("value").map(|v| self.expr(v));
                            if let (Some(key), Some(value)) = (key, value) {
                                self.name_entry(&key, &value);
                                entries.push((key, value));
                            }
                        }
                        "shorthand_property_identifier" => {
                            let key = self.property_key(child);
                            entries.push((key, self.expr(child)));
                        }
                        _ => {
                            let value = self.expr(child);
                            entries.push((Expr::new(ExprKind::Other(vec![]), span(child)), value));
                        }
                    }
                }
                ExprKind::Map(entries)
            }
            "pair" => ExprKind::Other(self.exprs(named(node))),

            "list_comprehension" | "set_comprehension" | "dictionary_comprehension" | "generator_expression" => {
                let mut clauses = Vec::new();
                let mut conditions = Vec::new();
                for child in named(node) {
                    match child.kind() {
                        "for_in_clause" => {
                            let bindings = child.child_by_field_name("left").map(|l| self.pattern_bindings(l));
                            let iterable = child.child_by_field_name("right").map(|r| self.expr(r));
                            if let (Some(bindings), Some(iterable)) = (bindings, iterable) {
                                clauses.push((bindings, iterable));
                            }
                        }
                        "if_clause" => conditions.extend(self.exprs(named(child))),
                        _ => {}
                    }
                }
                let element = field(&["body"]).map_or_else(|| Expr::new(ExprKind::Other(vec![]), at), |b| self.expr(b));
                ExprKind::Comprehension { clauses, conditions, element: Box::new(element) }
            }

            "lambda_expression"
            | "arrow_function"
            | "function_expression"
            | "lambda"
            | "func_literal"
            | "closure_expression"
            | "anonymous_function"
            | "generator_function"
            | "anonymous_method_expression" => {
                let single = field(&["parameter"]);
                let params = field(&["parameters"]);
                let params = match (single, params) {
                    (Some(p), _) => vec![p],
                    (_, Some(p)) if matches!(p.kind(), "identifier" | "implicit_parameter") => vec![p],
                    (_, Some(p)) => named(p),
                    _ => Vec::new(),
                };
                let body = field(&["body"]).or_else(|| named(node).into_iter().find(|n| is_block(n.kind())));
                return self.lambda(node, params, body);
            }

            "ERROR"
            | "type_annotation"
            | "type"
            | "type_arguments"
            | "type_descriptor"
            | "dimensions"
            | "label"
            | "statement_identifier"
            | "comment"
            | "interpolation_format_clause" => ExprKind::Other(vec![]),

            // Control flow used as a value
            "if_expression"
            | "match_expression"
            | "loop_expression"
            | "while_expression"
            | "for_expression"
            | "unsafe_block"
            | "return_expression"
            | "break_expression"
            | "continue_expression"
            | "throw_expression"
            | "switch_expression"
            | "when_expression"
            | "block" => {
                let mut body = Vec::new();
                self.stmt(node, &mut body);
                if let [Stmt { kind: StmtKind::Block(_), .. }] = body.as_slice() {
                    let Some(Stmt { kind: StmtKind::Block(inner), .. }) = body.pop() else { unreachable!() };
                    body = inner;
                }
                ExprKind::Block(body)
            }
            _ => ExprKind::Other(self.exprs(named(node))),
        };
        Expr::new(kind, at)
    }

    /// Object keys are constants even when written as bare identifiers.
    fn property_key(&mut self, node: Node) -> Expr {
        match node.kind() {
            "property_identifier" | "shorthand_property_identifier" | "private_property_identifier" => {
                Expr::new(ExprKind::Literal(Literal::Str(self.name(node))), span(node))
            }
            _ => self.expr(node),
        }
    }

    pub fn name_entry(&mut self, key: &Expr, value: &Expr) {
        if let Some(name) = key.as_str() {
            let name: Name = name.into();
            self.name_lambda(value, &name, key.span);
        }
    }

    /// `let`-style statement, naming a lambda initialiser after the variable.
    pub fn push_let(
        &mut self,
        out: &mut Vec<Stmt>,
        node: Node,
        bindings: Vec<Binding>,
        init: Option<Expr>,
        destructure: bool,
    ) {
        if let ([only], Some(init)) = (bindings.as_slice(), &init) {
            let (name, at) = (only.name.clone(), only.span);
            self.name_lambda(init, &name, at);
        }
        let kind = StmtKind::Let { bindings, init, destructure, hoisted: false, managed: false, persistent: false };
        self.push(out, kind, node);
    }
}

pub fn is_block(kind: &str) -> bool {
    matches!(
        kind,
        "block"
            | "compound_statement"
            | "statement_block"
            | "declaration_list"
            | "constructor_body"
            | "statement_list"
            | "colon_block"
            | "chunk"
    )
}

pub fn simple_loop(kind: LoopKind, cond: Option<Expr>, body: Vec<Stmt>) -> Loop {
    Loop {
        kind,
        init: Vec::new(),
        cond,
        update: Vec::new(),
        bindings: Vec::new(),
        iterable: None,
        reuses_bindings: false,
        body,
        otherwise: Vec::new(),
    }
}

/// Turns the value of a block into an explicit return, descending into branches.
fn return_tail(stmts: &mut [Stmt], src: &str, lang: Language) {
    let Some(last) = stmts.last_mut() else { return };
    // `expr;` discards its value in Rust.
    let terminated = lang == Language::Rust && src[last.span.end as usize..].trim_start().starts_with(';');
    match &mut last.kind {
        StmtKind::Expr(_) if !terminated => {
            let placeholder = StmtKind::Break(None);
            if let StmtKind::Expr(value) = std::mem::replace(&mut last.kind, placeholder) {
                last.kind = if matches!(value.kind, ExprKind::Assign { .. }) {
                    StmtKind::Expr(value)
                } else {
                    StmtKind::Return(Some(value))
                };
            }
        }
        StmtKind::If { then, otherwise: Some(otherwise), .. } => {
            return_tail(then, src, lang);
            return_tail(otherwise, src, lang);
        }
        StmtKind::Switch { cases, .. } => cases.iter_mut().for_each(|c| return_tail(&mut c.body, src, lang)),
        StmtKind::Block(body) => return_tail(body, src, lang),
        StmtKind::Try(t) => {
            return_tail(&mut t.body, src, lang);
            t.catches.iter_mut().for_each(|c| return_tail(&mut c.body, src, lang));
        }
        _ => {}
    }
}

fn compound_operator(op: &str) -> Option<BinaryOp> {
    match op {
        "=" | ":=" | "" | ":" | "=&" => None,
        ".=" => Some(BinaryOp::Concat),
        "+=" => Some(BinaryOp::Add),
        "-=" => Some(BinaryOp::Sub),
        "*=" => Some(BinaryOp::Mul),
        "/=" => Some(BinaryOp::Div),
        "%=" => Some(BinaryOp::Rem),
        "??=" | "||=" => Some(BinaryOp::Coalesce),
        _ => Some(BinaryOp::Bits),
    }
}

fn binary_operator(op: &str) -> BinaryOp {
    use BinaryOp::*;
    match op {
        "+" => Add,
        "-" => Sub,
        "*" => Mul,
        "/" | "//" => Div,
        // Python formats strings with `%`.
        "%" => Rem,
        "." | ".." => Concat,
        "&&" | "and" | "AND" => And,
        "||" | "or" | "OR" => Or,
        "??" | "?:" => Coalesce,
        "==" | "eq" => Eq,
        "!=" | "<>" | "~=" => Ne,
        "===" | "is" => Identical,
        "!==" | "is not" => NotIdentical,
        "<" => Lt,
        "<=" => Le,
        ">" => Gt,
        ">=" => Ge,
        // Membership and type tests yield booleans.
        "in" | "instanceof" => Eq,
        "not in" => Ne,
        "&" | "|" | "^" | "<<" | ">>" | ">>>" | "&^" => Bits,
        _ => Other,
    }
}

pub fn strip_quotes(text: &str) -> &str {
    let text = text.trim_start_matches(|c: char| c.is_ascii_alphabetic() || matches!(c, '@' | '$' | '#'));
    let text = text.trim_end_matches('#');
    for quote in ["\"\"\"", "'''", "\"", "'", "`"] {
        if text.len() >= 2 * quote.len()
            && let Some(inner) = text.strip_prefix(quote).and_then(|t| t.strip_suffix(quote))
        {
            return inner;
        }
    }
    text
}

/// `format!("{user}")` reads `user` although it is not an argument.
fn inline_format_args(args: &[Arg]) -> Vec<Arg> {
    let mut out = Vec::new();
    for arg in args {
        let Some(text) = arg.value.as_str() else { continue };
        let mut rest = text;
        while let Some(open) = rest.find('{') {
            rest = &rest[open + 1..];
            if let Some(escaped) = rest.strip_prefix('{') {
                rest = escaped;
                continue;
            }
            let name: String = rest.chars().take_while(|c| c.is_alphanumeric() || *c == '_').collect();
            if name.starts_with(|c: char| c.is_alphabetic() || c == '_') {
                let value = Expr::new(ExprKind::Name(name.as_str().into(), None), arg.value.span);
                out.push(Arg { name: None, value });
            }
        }
    }
    out
}
