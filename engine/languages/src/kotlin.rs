//! Kotlin. The grammar exposes few field names, so children are matched by kind and position.

use crate::lower::*;
use crate::{Capabilities, Frontend, Support};
use codeforge_core::{Language, Name, Span};
use codeforge_ir::*;
use tree_sitter::Node;

pub struct Kotlin;

impl Frontend for Kotlin {
    fn language(&self) -> Language {
        Language::Kotlin
    }

    fn grammar(&self, _path: &str) -> tree_sitter::Language {
        tree_sitter_kotlin_ng::LANGUAGE.into()
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities {
            syntax: Support::Full,
            symbols: Support::Full,
            control_flow: Support::Full,
            data_flow: Support::Full,
            cross_file: Support::Full,
            types: Support::Partial,
            limitations: &[
                "Types come from declarations and constructor-like calls; smart casts are ignored",
                "Scope functions (`let`, `apply`, ...) are treated as ordinary calls with a lambda",
                "Delegated properties and operator overloads are not modelled",
            ],
        }
    }

    fn statement(&self, lw: &mut Lowerer, node: Node, out: &mut Vec<Stmt>) -> bool {
        let children = named(node);
        match node.kind() {
            "package_header" => lw.module.namespace = children.first().map(|n| lw.name(*n)),
            "import" => {
                let Some(path) = children.first() else { return true };
                let text = lw.name(*path);
                let wildcard = lw.text(node).trim_end().ends_with('*');
                let (module, names) = if wildcard {
                    (text, Vec::new())
                } else {
                    let (module, name) = text.rsplit_once('.').unwrap_or(("", &text));
                    let local = children.get(1).map_or_else(|| name.into(), |a| lw.name(*a));
                    (module.into(), vec![ImportedName { name: name.into(), local, span: span(node) }])
                };
                lw.module.imports.push(Import {
                    module,
                    names,
                    alias: None,
                    wildcard,
                    side_effect: false,
                    deferred: lw.deferred(),
                    span: span(node),
                });
            }
            "class_declaration" | "object_declaration" => type_decl(lw, node),
            "function_declaration" => {
                let f = function(lw, node, FunctionKind::Function);
                lw.push(out, StmtKind::LocalFunction(f), node);
            }
            "property_declaration" => {
                let destructured = children.iter().find(|c| c.kind() == "multi_variable_declaration");
                let single = children.iter().find(|c| c.kind() == "variable_declaration");
                let init = initializer(lw, node);
                let bindings = match (destructured, single) {
                    (Some(d), _) => named(*d).into_iter().filter_map(|v| variable(lw, v)).collect(),
                    (None, Some(v)) => variable(lw, *v).into_iter().collect(),
                    _ => return true,
                };
                lw.push_let(out, node, bindings, init, destructured.is_some());
            }
            // The grammar parses bare `break` and `continue` as identifiers.
            "identifier" if lw.text(node) == "break" => lw.push(out, StmtKind::Break(None), node),
            "identifier" if lw.text(node) == "continue" => lw.push(out, StmtKind::Continue(None), node),
            "if_expression" => {
                let cond_node = node.child_by_field_name("condition");
                let cond = cond_node.map_or_else(|| Expr::new(ExprKind::Other(vec![]), span(node)), |c| lw.expr(c));
                let else_at = child_of_kind(node, &["else"]).map(|e| e.start_byte());
                let (mut then, mut otherwise) = (Vec::new(), else_at.map(|_| Vec::new()));
                for branch in children.into_iter().filter(|c| Some(*c) != cond_node) {
                    match (&mut otherwise, else_at) {
                        (Some(otherwise), Some(at)) if branch.start_byte() > at => otherwise.extend(lw.block(branch)),
                        _ => then.extend(lw.block(branch)),
                    }
                }
                lw.push(out, StmtKind::If { cond, then, otherwise }, node);
            }
            "for_statement" => {
                let mut parts = children.into_iter().filter(|c| c.kind() != "annotation");
                let bindings = parts.next().map(|v| {
                    let vars = if v.kind() == "multi_variable_declaration" { named(v) } else { vec![v] };
                    vars.into_iter().filter_map(|v| variable(lw, v)).collect()
                });
                let iterable = parts.next().map(|e| lw.expr(e));
                let body = parts.next().map(|b| lw.block(b)).unwrap_or_default();
                let l = Loop {
                    bindings: bindings.unwrap_or_default(),
                    iterable,
                    ..simple_loop(LoopKind::ForEach, None, body)
                };
                lw.push(out, StmtKind::Loop(Box::new(l)), node);
            }
            "when_expression" => when(lw, node, out),
            "try_expression" => {
                let mut result =
                    Try { resources: vec![], body: vec![], catches: vec![], otherwise: vec![], finally: None };
                for child in children {
                    match child.kind() {
                        "block" => result.body = lw.block(child),
                        "catch_block" => {
                            let parts = named(child);
                            let ty = parts.iter().find(|p| p.kind() == "user_type").map(|t| lw.type_text(*t));
                            let name = parts.iter().find(|p| p.kind() == "identifier");
                            let binding = name.map(|n| lw.binding(*n, ty.clone()));
                            let body =
                                parts.iter().find(|p| p.kind() == "block").map(|b| lw.block(*b)).unwrap_or_default();
                            result.catches.push(Catch {
                                types: ty.into_iter().collect(),
                                binding,
                                body,
                                span: span(child),
                            });
                        }
                        "finally_block" => {
                            let body = child_of_kind(child, &["block"]).map(|b| lw.block(b));
                            result.finally = Some(body.unwrap_or_default());
                        }
                        _ => {}
                    }
                }
                lw.push(out, StmtKind::Try(Box::new(result)), node);
            }
            "type_alias" | "file_annotation" | "getter" | "setter" => {}
            _ => return false,
        }
        true
    }

    fn expression(&self, lw: &mut Lowerer, node: Node) -> Option<Expr> {
        let at = span(node);
        let children = named(node);
        let kind = match node.kind() {
            "navigation_expression" => return Some(lw.member(*children.first()?, *children.last()?, node)),
            "call_expression" => {
                let callee = Box::new(lw.expr(*children.first()?));
                let mut args = Vec::new();
                for child in &children[1..] {
                    match child.kind() {
                        "value_arguments" => args.extend(lw.args(*child)),
                        "annotated_lambda" | "lambda_literal" => args.push(Arg { name: None, value: lw.expr(*child) }),
                        _ => {}
                    }
                }
                ExprKind::Call { callee, args }
            }
            "annotated_lambda" => {
                let lambda = children.into_iter().find(|c| c.kind() == "lambda_literal")?;
                return Some(lw.expr(lambda));
            }
            "lambda_literal" => return Some(lambda(lw, node)),
            "anonymous_function" => {
                let params = child_of_kind(node, &["function_value_parameters"]).map(named).unwrap_or_default();
                let body = child_of_kind(node, &["function_body"]);
                let body = body.and_then(|b| named(b).into_iter().next());
                return Some(lw.lambda(node, params, body));
            }
            "string_literal" | "multiline_string_literal" => return Some(string(lw, node)),
            "is_expression" => ExprKind::Other(vec![lw.expr(*children.first()?)]),
            "in_expression" => {
                let (left, right) = (Box::new(lw.expr(*children.first()?)), Box::new(lw.expr(*children.last()?)));
                ExprKind::Binary { op: BinaryOp::Eq, left, right }
            }
            "object_literal" => {
                let base =
                    child_of_kind(node, &["delegation_specifiers"]).map_or("Object", |d| base_type_name(lw.text(d)));
                let id = lw.begin_type(format!("{base}$anonymous").into(), TypeKind::Class, node, None);
                lw.type_mut(id).supertypes = vec![base.into()];
                if let Some(body) = child_of_kind(node, &["class_body"]) {
                    members(lw, id, body);
                }
                lw.end_type();
                ExprKind::New { ty: base.into(), args: Vec::new() }
            }
            "callable_reference" => ExprKind::Other(children.into_iter().take(1).map(|c| lw.expr(c)).collect()),
            // `return`, `throw`, `try`, `when` and `if` used as values
            "try_expression" | "when_expression" | "if_expression" => {
                let mut body = Vec::new();
                self.statement(lw, node, &mut body);
                ExprKind::Block(body)
            }
            _ => return None,
        };
        Some(Expr::new(kind, at))
    }
}

/// Kotlin strings: `$name` is a plain content node in this grammar.
fn string(lw: &mut Lowerer, node: Node) -> Expr {
    let at = span(node);
    let mut parts: Vec<Expr> = Vec::new();
    let mut text = String::new();
    let mut text_start = node.start_byte();
    let flush = |text: &mut String, start: usize, end: usize, parts: &mut Vec<Expr>| {
        if !text.is_empty() {
            let literal = ExprKind::Literal(Literal::Str(std::mem::take(text).as_str().into()));
            parts.push(Expr::new(literal, Span::new(start, end)));
        }
    };
    let mut dollar = false;
    for child in named(node) {
        if child.kind() == "interpolation" {
            flush(&mut text, text_start, child.start_byte(), &mut parts);
            if let Some(inner) = named(child).first() {
                let value = lw.expr(*inner);
                parts.push(value);
            }
            text_start = child.end_byte();
            continue;
        }
        let content = lw.text(child);
        if dollar && content.starts_with(|c: char| c.is_alphabetic() || c == '_') {
            let len = content.find(|c: char| !c.is_alphanumeric() && c != '_').unwrap_or(content.len());
            text.pop();
            flush(&mut text, text_start, child.start_byte(), &mut parts);
            let name_span = Span::new(child.start_byte(), child.start_byte() + len);
            parts.push(Expr::new(ExprKind::Name(content[..len].into(), None), name_span));
            text_start = child.start_byte() + len;
            text.push_str(&content[len..]);
        } else {
            text.push_str(content);
        }
        dollar = content.ends_with('$');
    }
    if parts.is_empty() {
        return Expr::new(ExprKind::Literal(Literal::Str(text.as_str().into())), at);
    }
    flush(&mut text, text_start, node.end_byte(), &mut parts);
    Expr::new(ExprKind::Template(parts), at)
}

fn variable(lw: &Lowerer, node: Node) -> Option<Binding> {
    let children = named(node);
    let name = children.iter().find(|c| c.kind() == "identifier")?;
    let ty = children.iter().find(|c| c.kind().ends_with("_type")).map(|t| lw.type_text(*t));
    (lw.text(*name) != "_").then(|| lw.binding(*name, ty))
}

/// The expression after `=` in a property declaration.
fn initializer(lw: &mut Lowerer, node: Node) -> Option<Expr> {
    let mut cursor = node.walk();
    let children: Vec<_> = node.children(&mut cursor).collect();
    if let Some(delegate) = children.iter().find(|c| c.kind() == "property_delegate") {
        return named(*delegate).first().map(|d| lw.expr(*d));
    }
    let position = children.iter().position(|c| c.kind() == "=")?;
    children[position + 1..].iter().find(|c| c.is_named() && !c.is_extra()).map(|c| lw.expr(*c))
}

fn lambda(lw: &mut Lowerer, node: Node) -> Expr {
    let id = lw.begin_function("<lambda>".into(), FunctionKind::Lambda, node, None);
    let mut params = Vec::new();
    let parameters = child_of_kind(node, &["lambda_parameters"]);
    for param in parameters.map(named).unwrap_or_default() {
        let vars = if param.kind() == "multi_variable_declaration" { named(param) } else { vec![param] };
        let bindings: Vec<_> = vars.into_iter().filter_map(|v| variable(lw, v)).collect();
        let ty = bindings.first().and_then(|b| b.ty.clone());
        params.push(plain_param(bindings, ty, span(param)));
    }
    if parameters.is_none() {
        // Implicit single parameter
        let at = Span::new(node.start_byte(), node.start_byte() + 1);
        params.push(plain_param(vec![Binding { name: "it".into(), ty: None, var: None, span: at }], None, at));
    }
    lw.function_mut(id).params = params;
    let mut body = Vec::new();
    for child in named(node).into_iter().filter(|c| c.kind() != "lambda_parameters") {
        lw.stmt(child, &mut body);
    }
    if let Some(last) = body.last_mut()
        && let StmtKind::Expr(value) = &last.kind
        && !matches!(value.kind, ExprKind::Assign { .. })
    {
        last.kind = StmtKind::Return(Some(value.clone()));
    }
    lw.end_function(id, Some(body));
    Expr::new(ExprKind::Lambda(id), span(node))
}

fn plain_param(bindings: Vec<Binding>, ty: Option<Name>, span: Span) -> Param {
    Param { bindings, ty, default: None, annotations: Vec::new(), variadic: false, receiver: false, span }
}

fn when(lw: &mut Lowerer, node: Node, out: &mut Vec<Stmt>) {
    let mut subject = None;
    let mut prefix = Vec::new();
    let mut cases = Vec::new();
    for child in named(node) {
        if child.kind() == "when_subject" {
            // `when (val x = f())`
            let parts = named(child);
            if let Some(var) = parts.iter().find(|p| p.kind() == "variable_declaration") {
                let init = parts.last().map(|e| lw.expr(*e));
                let bindings = variable(lw, *var).into_iter().collect();
                lw.push_let(&mut prefix, child, bindings, init, false);
            } else {
                subject = parts.last().map(|e| lw.expr(*e));
            }
        } else if child.kind() == "when_entry" {
            let conditions = fields(child, "condition");
            let body_node = named(child).into_iter().rfind(|c| !conditions.contains(c));
            let labels = lw.exprs(conditions);
            let body = body_node.map(|b| lw.block(b)).unwrap_or_default();
            let is_default = labels.is_empty();
            cases.push(Case {
                labels,
                is_default,
                guard: None,
                bindings: vec![],
                body,
                falls_through: false,
                span: span(child),
            });
        }
    }
    let stmt = Stmt { kind: StmtKind::Switch { subject, cases }, span: span(node) };
    if prefix.is_empty() {
        out.push(stmt);
    } else {
        prefix.push(stmt);
        lw.push(out, StmtKind::Block(prefix), node);
    }
}

fn modifiers(lw: &Lowerer, node: Node) -> Modifiers {
    let mut out = Modifiers { public: true, ..Default::default() };
    for word in child_of_kind(node, &["modifiers"]).map(named).unwrap_or_default() {
        match lw.text(word) {
            "private" => (out.private, out.public) = (true, false),
            "abstract" => out.is_abstract = true,
            "override" => out.is_override = true,
            "suspend" => out.is_async = true,
            "const" => out.is_const = true,
            _ => {}
        }
    }
    out.is_const |= child_of_kind(node, &["val"]).is_some();
    out
}

fn parameters(lw: &mut Lowerer, node: Node) -> Vec<Param> {
    let mut out: Vec<Param> = Vec::new();
    let mut annotations = Vec::new();
    let mut variadic = false;
    let mut after_equals = false;
    let mut cursor = node.walk();
    let children: Vec<_> = node.children(&mut cursor).collect();
    for child in children {
        match child.kind() {
            "parameter_modifiers" => {
                annotations = lw.annotations(child);
                variadic = lw.text(child).contains("vararg");
            }
            "parameter" | "class_parameter" => {
                let parts = named(child);
                let Some(name) = parts.iter().find(|p| p.kind() == "identifier") else { continue };
                let ty = parts.iter().find(|p| p.kind().ends_with("_type")).map(|t| lw.type_text(*t));
                let mut param = plain_param(vec![lw.binding(*name, ty.clone())], ty, span(child));
                param.annotations = std::mem::take(&mut annotations);
                param.annotations.extend(lw.annotations(child));
                param.variadic = std::mem::take(&mut variadic);
                if child.kind() == "class_parameter" {
                    param.default = initializer(lw, child);
                }
                out.push(param);
            }
            "=" => after_equals = true,
            _ if after_equals && child.is_named() => {
                after_equals = false;
                let default = Some(lw.expr(child));
                if let Some(last) = out.last_mut() {
                    last.default = default;
                }
            }
            _ => {}
        }
    }
    out
}

fn function(lw: &mut Lowerer, node: Node, kind: FunctionKind) -> FunctionId {
    let name_node = node.child_by_field_name("name");
    let name = name_node.map_or_else(|| "<init>".into(), |n| lw.name(n));
    let f = lw.begin_function(name, kind, node, name_node);
    let list = child_of_kind(node, &["function_value_parameters"]);
    let params = list.map(|l| parameters(lw, l)).unwrap_or_default();
    // The return type follows the parameter list.
    let after = list.map_or(0, |l| l.end_byte());
    let return_type = named(node).into_iter().find(|c| c.kind().ends_with("_type") && c.start_byte() >= after);
    let return_type = return_type.map(|t| lw.type_text(t));
    let annotations = lw.annotations(node);
    let mods = modifiers(lw, node);
    let function = lw.function_mut(f);
    function.params = params;
    function.return_type = return_type;
    function.annotations = annotations;
    function.modifiers = Modifiers { is_const: false, ..mods };
    let body = child_of_kind(node, &["function_body", "block"]).map(|b| {
        let inner = if b.kind() == "function_body" { named(b).into_iter().next().unwrap_or(b) } else { b };
        // `{ ... }` needs explicit returns; `= expr` returns its value.
        if inner.kind() == "block" { lw.block(inner) } else { lw.body(inner, Tail::Return) }
    });
    lw.end_function(f, body);
    f
}

fn type_decl(lw: &mut Lowerer, node: Node) {
    let Some(name) = node.child_by_field_name("name") else { return };
    let is = |word: &str| child_of_kind(node, &[word]).is_some();
    let kind = match () {
        _ if node.kind() == "object_declaration" => TypeKind::Object,
        _ if is("interface") => TypeKind::Interface,
        _ if is("enum_class_body") => TypeKind::Enum,
        _ => TypeKind::Class,
    };
    let id = lw.begin_type(lw.name(name), kind, node, Some(name));
    let bases = child_of_kind(node, &["delegation_specifiers"]).map(named).unwrap_or_default();
    let supertypes = bases.into_iter().map(|b| base_type_name(lw.text(b)).into()).collect();
    let annotations = lw.annotations(node);
    let mods = modifiers(lw, node);
    let decl = lw.type_mut(id);
    decl.supertypes = supertypes;
    decl.annotations = annotations;
    decl.modifiers = mods;
    if let Some(list) =
        child_of_kind(node, &["primary_constructor"]).and_then(|c| child_of_kind(c, &["class_parameters"]))
    {
        for param in parameters(lw, list) {
            for b in param.bindings {
                let modifiers = Modifiers { public: true, ..Default::default() };
                let field = Field {
                    name: b.name,
                    ty: b.ty,
                    init: None,
                    annotations: param.annotations.clone(),
                    modifiers,
                    span: b.span,
                };
                lw.type_mut(id).fields.push(field);
            }
        }
    }
    if let Some(body) = child_of_kind(node, &["class_body", "enum_class_body"]) {
        members(lw, id, body);
    }
    lw.end_type();
}

fn members(lw: &mut Lowerer, id: TypeId, body: Node) {
    for member in named(body) {
        match member.kind() {
            "property_declaration" => {
                let Some(var) = child_of_kind(member, &["variable_declaration"]).and_then(|v| variable(lw, v)) else {
                    continue;
                };
                let init = initializer(lw, member);
                let field = Field {
                    name: var.name,
                    ty: var.ty,
                    init,
                    annotations: lw.annotations(member),
                    modifiers: modifiers(lw, member),
                    span: span(member),
                };
                lw.type_mut(id).fields.push(field);
                for accessor in named(member).into_iter().filter(|c| matches!(c.kind(), "getter" | "setter")) {
                    let f = function(lw, accessor, FunctionKind::Method);
                    lw.function_mut(f).name = format!("<{}>", accessor.kind()).into();
                }
            }
            "function_declaration" => {
                function(lw, member, FunctionKind::Method);
            }
            "secondary_constructor" => {
                function(lw, member, FunctionKind::Constructor);
            }
            "anonymous_initializer" => {
                let f = lw.begin_function("<init>".into(), FunctionKind::Method, member, None);
                let block = child_of_kind(member, &["block"]).map(|b| lw.block(b));
                lw.end_function(f, Some(block.unwrap_or_default()));
            }
            "companion_object" => {
                // Members are called through the enclosing class name.
                if let Some(inner) = child_of_kind(member, &["class_body"]) {
                    members(lw, id, inner);
                }
            }
            "enum_entry" => {}
            _ => {
                let mut ignored = Vec::new();
                lw.stmt(member, &mut ignored);
            }
        }
    }
}
