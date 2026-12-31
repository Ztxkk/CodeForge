use crate::lower::*;
use crate::{Capabilities, Frontend, Support};
use codeforge_core::{Language, Name};
use codeforge_ir::*;
use tree_sitter::Node;

pub struct Go;

impl Frontend for Go {
    fn language(&self) -> Language {
        Language::Go
    }

    fn grammar(&self, _path: &str) -> tree_sitter::Language {
        tree_sitter_go::LANGUAGE.into()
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
                "Interface method calls are not dispatched to implementations",
                "Channels are not modelled: values received from a channel carry no taint",
            ],
        }
    }

    fn statement(&self, lw: &mut Lowerer, node: Node, out: &mut Vec<Stmt>) -> bool {
        match node.kind() {
            "package_clause" => lw.module.namespace = named(node).first().map(|n| lw.name(*n)),
            "import_declaration" => {
                let specs = named(node).into_iter();
                let specs = specs.flat_map(|n| if n.kind() == "import_spec_list" { named(n) } else { vec![n] });
                for spec in specs {
                    let Some(path) = spec.child_by_field_name("path") else { continue };
                    let module: Name = strip_quotes(lw.text(path)).into();
                    let name = spec.child_by_field_name("name");
                    let special = name.map(|n| n.kind());
                    let default = module.rsplit('/').find(|s| !is_version(s)).unwrap_or(&module).into();
                    lw.module.imports.push(Import {
                        alias: match special {
                            Some("blank_identifier" | "dot") => None,
                            Some(_) => name.map(|n| lw.name(n)),
                            None => Some(default),
                        },
                        module,
                        names: Vec::new(),
                        wildcard: special == Some("dot"),
                        side_effect: special == Some("blank_identifier"),
                        deferred: lw.deferred(),
                        span: span(spec),
                    });
                }
            }
            "type_declaration" => {
                for spec in named(node).into_iter().filter(|s| s.kind() == "type_spec") {
                    type_spec(lw, spec);
                }
            }
            "function_declaration" | "method_declaration" => function(lw, node, out),
            "var_declaration" | "const_declaration" => {
                let specs = named(node).into_iter();
                let specs = specs.flat_map(|s| if s.kind() == "var_spec_list" { named(s) } else { vec![s] });
                for spec in specs {
                    let ty = spec.child_by_field_name("type").map(|t| lw.type_text(t));
                    let names = fields(spec, "name");
                    let values = spec.child_by_field_name("value").map(named).unwrap_or_default();
                    declare(lw, spec, names, values, ty, out);
                }
            }
            "short_var_declaration" => {
                let names = node.child_by_field_name("left").map(named).unwrap_or_default();
                let values = node.child_by_field_name("right").map(named).unwrap_or_default();
                declare(lw, node, names, values, None, out);
            }
            "assignment_statement" => {
                let left = node.child_by_field_name("left").map(named).unwrap_or_default();
                let right = node.child_by_field_name("right").map(named).unwrap_or_default();
                let op = node.child_by_field_name("operator").map_or("=", |o| lw.text(o));
                let op = (op != "=").then_some(if op == "+=" { BinaryOp::Add } else { BinaryOp::Bits });
                if left.len() == right.len() {
                    for (target, value) in left.into_iter().zip(right) {
                        assign(lw, node, target, value, op, out);
                    }
                } else {
                    let value = Box::new(sequence(lw, right, node));
                    let target = Box::new(sequence(lw, left, node));
                    let expr = Expr::new(ExprKind::Assign { target, op, value }, span(node));
                    lw.push(out, StmtKind::Expr(expr), node);
                }
            }
            "inc_statement" | "dec_statement" => {
                let expr = lw.expr(node);
                lw.push(out, StmtKind::Expr(expr), node);
            }
            "for_statement" => {
                let body = node.child_by_field_name("body").map(|b| lw.block(b)).unwrap_or_default();
                let clause = named(node).into_iter().find(|n| Some(*n) != node.child_by_field_name("body"));
                let l = match clause {
                    Some(c) if c.kind() == "for_clause" => {
                        let mut init = Vec::new();
                        if let Some(i) = c.child_by_field_name("initializer") {
                            lw.stmt(i, &mut init);
                        }
                        let cond = c.child_by_field_name("condition").map(|n| lw.expr(n));
                        let update = c.child_by_field_name("update").map(|n| lw.expr(n)).into_iter().collect();
                        Loop { init, update, ..simple_loop(LoopKind::For, cond, body) }
                    }
                    Some(c) if c.kind() == "range_clause" => {
                        let bindings =
                            c.child_by_field_name("left").map(|l| lw.pattern_bindings(l)).unwrap_or_default();
                        let iterable = c.child_by_field_name("right").map(|r| lw.expr(r));
                        let reuses_bindings = !lw.text(c).contains(":=");
                        Loop { bindings, iterable, reuses_bindings, ..simple_loop(LoopKind::ForEach, None, body) }
                    }
                    Some(cond) => simple_loop(LoopKind::While, Some(lw.expr(cond)), body),
                    None => simple_loop(LoopKind::While, None, body),
                };
                lw.push(out, StmtKind::Loop(Box::new(l)), node);
            }
            "expression_switch_statement" | "type_switch_statement" | "select_statement" => switch(lw, node, out),
            "defer_statement" => {
                if let Some(call) = named(node).first() {
                    let call = lw.expr(*call);
                    lw.push(out, StmtKind::Defer(call), node);
                }
            }
            "go_statement" => {
                if let Some(call) = named(node).first() {
                    let call = lw.expr(*call);
                    lw.push(out, StmtKind::Expr(call), node);
                }
            }
            "send_statement" | "receive_statement" => {
                let names = node.child_by_field_name("left").map(named).unwrap_or_default();
                let value = first(node, &["right", "value"]).map(|v| lw.expr(v));
                if names.is_empty() {
                    let mut parts: Vec<Expr> =
                        node.child_by_field_name("channel").map(|c| lw.expr(c)).into_iter().collect();
                    parts.extend(value);
                    lw.push(out, StmtKind::Expr(Expr::new(ExprKind::Other(parts), span(node))), node);
                } else {
                    let bindings = names.into_iter().map(|n| lw.binding(n, None)).collect();
                    lw.push_let(out, node, bindings, value, true);
                }
            }
            "fallthrough_statement" => {}
            _ => return false,
        }
        true
    }

    fn expression(&self, lw: &mut Lowerer, node: Node) -> Option<Expr> {
        let kind = match node.kind() {
            "composite_literal" => {
                let ty = node.child_by_field_name("type")?;
                let elements = node.child_by_field_name("body").map(named).unwrap_or_default();
                if matches!(ty.kind(), "slice_type" | "array_type" | "implicit_length_array_type") {
                    let elements = lw.exprs(elements);
                    return Some(Expr::new(ExprKind::Sequence(elements), span(node)));
                }
                let mut entries = Vec::new();
                for element in elements {
                    let (key, value) = (element.child_by_field_name("key"), element.child_by_field_name("value"));
                    let value = lw.expr(value.unwrap_or(element));
                    entries.push((key.map(|k| lw.expr(k)), value));
                }
                if ty.kind() == "map_type" {
                    let missing = || Expr::new(ExprKind::Other(vec![]), span(node));
                    ExprKind::Map(entries.into_iter().map(|(k, v)| (k.unwrap_or_else(missing), v)).collect())
                } else {
                    let args =
                        entries.into_iter().map(|(k, value)| Arg { name: k.and_then(|k| k.as_name().cloned()), value });
                    ExprKind::New { ty: lw.type_text(ty), args: args.collect() }
                }
            }
            "literal_value" => ExprKind::Sequence(lw.exprs(named(node))),
            "keyed_element" => ExprKind::Other(lw.exprs(named(node))),
            "slice_type" | "map_type" | "array_type" | "pointer_type" | "channel_type" | "function_type"
            | "struct_type" | "interface_type" | "qualified_type" => ExprKind::Name(lw.type_text(node), None),
            _ => return None,
        };
        Some(Expr::new(kind, span(node)))
    }
}

/// `v2` in `github.com/x/y/v2` is not the package name.
fn is_version(segment: &str) -> bool {
    segment.strip_prefix('v').is_some_and(|rest| !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()))
}

fn first<'t>(node: Node<'t>, names: &[&str]) -> Option<Node<'t>> {
    names.iter().find_map(|n| node.child_by_field_name(n))
}

fn is_exported(name: &str) -> bool {
    name.starts_with(char::is_uppercase)
}

fn sequence(lw: &mut Lowerer, mut nodes: Vec<Node>, at: Node) -> Expr {
    if nodes.len() == 1 { lw.expr(nodes.remove(0)) } else { Expr::new(ExprKind::Sequence(lw.exprs(nodes)), span(at)) }
}

fn assign(lw: &mut Lowerer, node: Node, target: Node, value: Node, op: Option<BinaryOp>, out: &mut Vec<Stmt>) {
    let value = Box::new(lw.expr(value));
    if lw.text(target) == "_" {
        // `_ = x` evaluates and discards.
        lw.push(out, StmtKind::Expr(*value), node);
        return;
    }
    let target = Box::new(lw.expr(target));
    let expr = Expr::new(ExprKind::Assign { target, op, value }, span(node));
    lw.push(out, StmtKind::Expr(expr), node);
}

/// `a, b := f()` binds parts of one value; `a, b := 1, 2` is two declarations.
fn declare(lw: &mut Lowerer, node: Node, names: Vec<Node>, values: Vec<Node>, ty: Option<Name>, out: &mut Vec<Stmt>) {
    if names.len() == values.len() || values.is_empty() {
        let mut values = values.into_iter();
        for name in names {
            let init = values.next().map(|v| lw.expr(v));
            if lw.text(name) == "_" {
                if let Some(init) = init {
                    lw.push(out, StmtKind::Expr(init), node);
                }
                continue;
            }
            let bindings = vec![lw.binding(name, ty.clone())];
            lw.push_let(out, node, bindings, init, false);
        }
        return;
    }
    let init = Some(sequence(lw, values, node));
    let names = names.into_iter().filter(|n| lw.text(*n) != "_").collect::<Vec<_>>();
    let bindings = names.into_iter().map(|n| lw.binding(n, None)).collect();
    lw.push_let(out, node, bindings, init, true);
}

fn function(lw: &mut Lowerer, node: Node, out: &mut Vec<Stmt>) {
    let Some(name_node) = node.child_by_field_name("name") else { return };
    let name = lw.name(name_node);
    let public = is_exported(&name) || matches!(&*name, "main" | "init");
    let receiver = node.child_by_field_name("receiver").map(named).unwrap_or_default().into_iter().next();
    if let Some(receiver) = receiver {
        // Methods may be declared before or in another file than their type.
        let ty: Name =
            receiver.child_by_field_name("type").map_or_else(|| "?".into(), |t| base_type_name(lw.text(t)).into());
        let known = lw.module.types.iter().position(|t| t.name == ty);
        let id = known.map(|i| i as TypeId).unwrap_or_else(|| {
            let id = lw.begin_type(ty, TypeKind::Struct, receiver, None);
            lw.end_type();
            id
        });
        lw.types.push(id);
    }
    let kind = if receiver.is_some() { FunctionKind::Method } else { FunctionKind::Function };
    let f = lw.begin_function(name, kind, node, Some(name_node));
    let mut params: Vec<Param> = receiver.map(|r| lw.param(r)).unwrap_or_default();
    params.iter_mut().for_each(|p| p.receiver = true);
    for param in node.child_by_field_name("parameters").map(named).unwrap_or_default() {
        params.extend(lw.param(param));
    }
    let result = node.child_by_field_name("result");
    let return_type = result.map(|r| lw.type_text(r));
    // Named results are locals that a bare `return` reads.
    let mut body = Vec::new();
    let mut result_names = Vec::new();
    if let Some(list) = result.filter(|r| r.kind() == "parameter_list") {
        for param in named(list) {
            for p in lw.param(param) {
                result_names.extend(p.bindings.iter().map(|b| b.name.clone()));
                let kind = StmtKind::Let {
                    bindings: p.bindings,
                    init: None,
                    destructure: false,
                    hoisted: true,
                    managed: false,
                    persistent: true,
                };
                lw.push(&mut body, kind, param);
            }
        }
    }
    let function = lw.function_mut(f);
    function.params = params;
    function.return_type = return_type;
    function.modifiers = Modifiers { public, private: !public, ..Default::default() };
    let has_body = node.child_by_field_name("body").map(|b| body.extend(lw.block(b))).is_some();
    lw.end_function(f, has_body.then_some(body));
    if receiver.is_some() {
        lw.types.pop();
    } else {
        lw.push(out, StmtKind::LocalFunction(f), node);
    }
}

fn type_spec(lw: &mut Lowerer, node: Node) {
    let (Some(name_node), Some(ty)) = (node.child_by_field_name("name"), node.child_by_field_name("type")) else {
        return;
    };
    let name = lw.name(name_node);
    let kind = if ty.kind() == "interface_type" { TypeKind::Interface } else { TypeKind::Struct };
    // A method declared earlier in the file already created the type.
    let existing = lw.module.types.iter().position(|t| t.name == name);
    let id = match existing {
        Some(i) => i as TypeId,
        None => {
            let id = lw.begin_type(name.clone(), kind, node, Some(name_node));
            lw.end_type();
            id
        }
    };
    let mut supertypes = Vec::new();
    let mut members = Vec::new();
    let list = child_of_kind(ty, &["field_declaration_list"]);
    for field in list.map(named).unwrap_or_default() {
        let Some(field_ty) = field.child_by_field_name("type") else { continue };
        let names = fields(field, "name");
        if names.is_empty() {
            supertypes.push(base_type_name(lw.text(field_ty)).into());
        }
        for n in names {
            let field_name = lw.name(n);
            let public = is_exported(&field_name);
            members.push(Field {
                name: field_name,
                ty: Some(lw.type_text(field_ty)),
                init: None,
                annotations: Vec::new(),
                modifiers: Modifiers { public, private: !public, ..Default::default() },
                span: span(n),
            });
        }
    }
    let decl = lw.type_mut(id);
    decl.kind = kind;
    decl.span = span(node);
    decl.name_span = span(name_node);
    decl.modifiers.public = is_exported(&name);
    decl.supertypes = supertypes;
    decl.fields = members;
}

fn switch(lw: &mut Lowerer, node: Node, out: &mut Vec<Stmt>) {
    let mut prefix = Vec::new();
    if let Some(init) = node.child_by_field_name("initializer") {
        lw.stmt(init, &mut prefix);
    }
    let subject = node.child_by_field_name("value").map(|v| lw.expr(v));
    if let (Some(alias), Some(value)) = (node.child_by_field_name("alias"), &subject) {
        let bindings = lw.pattern_bindings(alias);
        lw.push_let(&mut prefix, alias, bindings, Some(value.clone()), false);
    }
    let mut cases = Vec::new();
    for clause in named(node).into_iter().filter(|c| c.kind().ends_with("_case")) {
        let mut body = Vec::new();
        let value = clause.child_by_field_name("value");
        let labels = match clause.kind() {
            "expression_case" => value.map(named).map(|v| lw.exprs(v)).unwrap_or_default(),
            "default_case" => Vec::new(),
            _ => vec![Expr::new(ExprKind::Other(vec![]), span(clause))],
        };
        if let Some(communication) = clause.child_by_field_name("communication") {
            lw.stmt(communication, &mut body);
        }
        let skip = [value, clause.child_by_field_name("communication")];
        let types = fields(clause, "type");
        for child in named(clause).into_iter().filter(|c| !skip.contains(&Some(*c)) && !types.contains(c)) {
            if is_block(child.kind()) { body.extend(lw.block(child)) } else { lw.stmt(child, &mut body) }
        }
        let falls_through = named(clause).last().is_some_and(|l| {
            l.kind() == "fallthrough_statement" || named(*l).last().is_some_and(|s| s.kind() == "fallthrough_statement")
        });
        let is_default = clause.kind() == "default_case";
        cases.push(Case { labels, is_default, guard: None, bindings: vec![], body, falls_through, span: span(clause) });
    }
    // `select` without a default blocks until one case is ready.
    if node.kind() == "select_statement"
        && let Some(last) = cases.last_mut()
    {
        last.is_default = true;
    }
    let stmt = Stmt { kind: StmtKind::Switch { subject, cases }, span: span(node) };
    if prefix.is_empty() {
        out.push(stmt);
    } else {
        prefix.push(stmt);
        lw.push(out, StmtKind::Block(prefix), node);
    }
}
