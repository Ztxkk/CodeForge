use crate::lower::*;
use crate::{Capabilities, Frontend, Support};
use codeforge_core::{Language, Name};
use codeforge_ir::*;
use tree_sitter::Node;

pub struct Php;

impl Frontend for Php {
    fn language(&self) -> Language {
        Language::Php
    }

    fn grammar(&self, _path: &str) -> tree_sitter::Language {
        tree_sitter_php::LANGUAGE_PHP.into()
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities {
            syntax: Support::Full,
            symbols: Support::Full,
            control_flow: Support::Full,
            data_flow: Support::Full,
            cross_file: Support::Partial,
            types: Support::Partial,
            limitations: &[
                "Variable variables, `extract` and dynamic includes are opaque",
                "Autoloading is approximated by class name; Composer class maps are not read",
            ],
        }
    }

    fn statement(&self, lw: &mut Lowerer, node: Node, out: &mut Vec<Stmt>) -> bool {
        match node.kind() {
            "namespace_definition" => {
                let name = node.child_by_field_name("name").map(|n| lw.text(n).replace('\\', "."));
                lw.module.namespace = name.map(Name::from);
                if let Some(body) = node.child_by_field_name("body") {
                    named(body).into_iter().for_each(|c| lw.stmt(c, out));
                }
            }
            "namespace_use_declaration" => {
                let prefix = child_of_kind(node, &["namespace_name"]).map(|n| lw.text(n).to_string());
                let group = node.child_by_field_name("body");
                for clause in group.map(named).unwrap_or_else(|| named(node)) {
                    if clause.kind() != "namespace_use_clause" {
                        continue;
                    }
                    let Some(path) = named(clause).into_iter().next() else { continue };
                    let full = match (&prefix, group.is_some()) {
                        (Some(prefix), true) => format!("{prefix}\\{}", lw.text(path)),
                        _ => lw.text(path).trim_start_matches('\\').to_string(),
                    };
                    let (module, name) = full.rsplit_once('\\').unwrap_or(("", &full));
                    let local = clause.child_by_field_name("alias").map_or_else(|| name.into(), |a| lw.name(a));
                    lw.module.imports.push(Import {
                        module: module.replace('\\', ".").into(),
                        names: vec![ImportedName { name: name.into(), local, span: span(clause) }],
                        alias: None,
                        wildcard: false,
                        side_effect: false,
                        deferred: lw.deferred(),
                        span: span(clause),
                    });
                }
            }
            "function_definition" => {
                let f = function(lw, node, FunctionKind::Function);
                lw.push(out, StmtKind::LocalFunction(f), node);
            }
            "class_declaration" | "interface_declaration" | "trait_declaration" | "enum_declaration" => {
                type_decl(lw, node)
            }
            "const_declaration" => {
                for element in named(node).into_iter().filter(|e| e.kind() == "const_element") {
                    let parts = named(element);
                    if let [name, value] = parts.as_slice() {
                        let init = Some(lw.expr(*value));
                        let bindings = vec![lw.binding(*name, None)];
                        lw.push_let(out, element, bindings, init, false);
                    }
                }
            }
            "echo_statement" => {
                let children = named(node);
                let values = match children.as_slice() {
                    [list] if list.kind() == "sequence_expression" => named(*list),
                    _ => children,
                };
                let args = values.into_iter().map(|n| Arg { name: None, value: lw.expr(n) }).collect();
                let call = lw.call_named("echo", args, node);
                lw.push(out, StmtKind::Expr(call), node);
            }
            // `<?= $x ?>` is an echo.
            "expression_statement" if lw.src[..node.start_byte()].trim_end().ends_with("<?=") => {
                let args = named(node).into_iter().map(|n| Arg { name: None, value: lw.expr(n) }).collect();
                let mut call = lw.call_named("echo", args, node);
                // Calls are told apart by their span; without the tag it equals that of `$x`.
                call.span.start = lw.src[..node.start_byte()].rfind("<?=").map_or(call.span.start, |i| i as u32);
                lw.push(out, StmtKind::Expr(call), node);
            }
            "exit_statement" => {
                let args = named(node).into_iter().map(|n| Arg { name: None, value: lw.expr(n) }).collect();
                let call = lw.call_named("exit", args, node);
                lw.push(out, StmtKind::Expr(call), node);
            }
            "unset_statement" => {
                let args = named(node).into_iter().map(|n| Arg { name: None, value: lw.expr(n) }).collect();
                let call = lw.call_named("unset", args, node);
                lw.push(out, StmtKind::Expr(call), node);
            }
            "global_declaration" => {
                let names = named(node).into_iter().map(|n| lw.name(n)).collect();
                lw.push(out, StmtKind::OuterNames(names), node);
            }
            "function_static_declaration" => {
                for item in named(node) {
                    let Some(name) = item.child_by_field_name("name") else { continue };
                    let init = item.child_by_field_name("value").map(|v| lw.expr(v));
                    let bindings = vec![lw.binding(name, None)];
                    let kind = StmtKind::Let {
                        bindings,
                        init,
                        destructure: false,
                        hoisted: true,
                        managed: false,
                        persistent: true,
                    };
                    lw.push(out, kind, item);
                }
            }
            "foreach_statement" => {
                let body_node = node.child_by_field_name("body");
                let parts: Vec<_> = named(node).into_iter().filter(|n| Some(*n) != body_node).collect();
                let iterable = parts.first().map(|n| lw.expr(*n));
                let bindings = parts.get(1).map(|n| lw.pattern_bindings(*n)).unwrap_or_default();
                let body = body_node.map(|b| lw.block(b)).unwrap_or_default();
                // Loop variables stay visible after the loop, like other PHP assignments.
                let l =
                    Loop { bindings, iterable, reuses_bindings: true, ..simple_loop(LoopKind::ForEach, None, body) };
                lw.push(out, StmtKind::Loop(Box::new(l)), node);
            }
            "match_expression" => {
                let subject = node.child_by_field_name("condition").map(|s| lw.expr(s));
                let mut cases = Vec::new();
                for arm in node.child_by_field_name("body").map(named).unwrap_or_default() {
                    let labels = arm.child_by_field_name("conditional_expressions").map(named).unwrap_or_default();
                    let labels = lw.exprs(labels);
                    let mut body = Vec::new();
                    if let Some(value) = arm.child_by_field_name("return_expression") {
                        lw.stmt(value, &mut body);
                    }
                    let is_default = arm.kind() == "match_default_expression";
                    cases.push(Case {
                        labels,
                        is_default,
                        guard: None,
                        bindings: vec![],
                        body,
                        falls_through: false,
                        span: span(arm),
                    });
                }
                lw.push(out, StmtKind::Switch { subject, cases }, node);
            }
            "text_interpolation" | "namespace_use_group" => {}
            _ => return false,
        }
        true
    }

    fn expression(&self, lw: &mut Lowerer, node: Node) -> Option<Expr> {
        let at = span(node);
        let one_arg = |lw: &mut Lowerer, name: &str| {
            let args = named(node).into_iter().map(|n| Arg { name: None, value: lw.expr(n) }).collect();
            lw.call_named(name, args, node)
        };
        Some(match node.kind() {
            "variable_name" if lw.text(node) == "$this" => Expr::new(ExprKind::This, at),
            "include_expression" | "include_once_expression" | "require_expression" | "require_once_expression" => {
                let call = one_arg(lw, node.kind().trim_end_matches("_expression"));
                if let ExprKind::Call { args, .. } = &call.kind
                    && let Some(path) = args.first().and_then(|a| included_path(&a.value))
                {
                    lw.module.imports.push(Import {
                        module: path,
                        names: Vec::new(),
                        alias: None,
                        wildcard: true,
                        side_effect: true,
                        deferred: lw.deferred(),
                        span: at,
                    });
                }
                call
            }
            "print_intrinsic" => one_arg(lw, "print"),
            "shell_command_expression" => {
                // Backticks run the interpolated text in a shell.
                let mut parts = Vec::new();
                for child in named(node) {
                    let value = if child.kind() == "string_content" {
                        Expr::new(ExprKind::Literal(Literal::Str(lw.text(child).into())), span(child))
                    } else {
                        lw.expr(child)
                    };
                    parts.push(value);
                }
                let value = Expr::new(ExprKind::Template(parts), at);
                lw.call_named("shell_exec", vec![Arg { name: None, value }], node)
            }
            "dynamic_variable_name" => Expr::new(ExprKind::Other(lw.exprs(named(node))), at),
            _ => return None,
        })
    }
}

/// `"a.php"`, `__DIR__ . "/a.php"`
fn included_path(expr: &Expr) -> Option<Name> {
    match &expr.kind {
        ExprKind::Literal(Literal::Str(s)) => Some(s.trim_start_matches('/').into()),
        ExprKind::Binary { op: BinaryOp::Concat, left, right } if left.as_name().is_some_and(|n| &**n == "__DIR__") => {
            included_path(right)
        }
        ExprKind::Other(items) if items.len() == 1 => included_path(&items[0]),
        _ => None,
    }
}

fn function(lw: &mut Lowerer, node: Node, kind: FunctionKind) -> FunctionId {
    let name_node = node.child_by_field_name("name");
    let name = name_node.map_or_else(|| "?".into(), |n| lw.name(n));
    let kind = if kind == FunctionKind::Method && &*name == "__construct" { FunctionKind::Constructor } else { kind };
    let f = lw.begin_function(name, kind, node, name_node);
    let params = node.child_by_field_name("parameters").map(named).unwrap_or_default();
    let owner = lw.module.functions[f as usize].owner;
    let mut lowered = Vec::new();
    for param in params {
        let items = lw.param(param);
        // Constructor promotion declares a field and assigns it.
        if let (true, Some(owner)) = (param.kind() == "property_promotion_parameter", owner) {
            for b in items.iter().flat_map(|p| &p.bindings) {
                let private = param.child_by_field_name("visibility").is_some_and(|v| lw.text(v) == "private");
                let field = Field {
                    name: b.name.clone(),
                    ty: b.ty.clone(),
                    init: None,
                    annotations: Vec::new(),
                    modifiers: Modifiers { private, public: !private, ..Default::default() },
                    span: b.span,
                };
                lw.type_mut(owner).fields.push(field);
            }
        }
        lowered.extend(items);
    }
    let private = child_of_kind(node, &["visibility_modifier"]).is_some_and(|v| lw.text(v) == "private");
    let is_static = child_of_kind(node, &["static_modifier"]).is_some();
    let is_abstract = child_of_kind(node, &["abstract_modifier"]).is_some();
    let annotations = node.child_by_field_name("attributes").map(|a| lw.annotations(a)).unwrap_or_default();
    let return_type = node.child_by_field_name("return_type").map(|t| lw.type_text(t));
    let function = lw.function_mut(f);
    function.params = lowered;
    function.annotations = annotations;
    function.return_type = return_type;
    function.modifiers = Modifiers { public: !private, private, is_static, is_abstract, ..Default::default() };
    let body = node.child_by_field_name("body").map(|b| lw.block(b));
    lw.end_function(f, body);
    f
}

fn type_decl(lw: &mut Lowerer, node: Node) {
    let kind = match node.kind() {
        "interface_declaration" => TypeKind::Interface,
        "trait_declaration" => TypeKind::Trait,
        "enum_declaration" => TypeKind::Enum,
        _ => TypeKind::Class,
    };
    let Some(name) = node.child_by_field_name("name") else { return };
    let id = lw.begin_type(lw.name(name), kind, node, Some(name));
    let mut supertypes: Vec<Name> = Vec::new();
    for clause in named(node).into_iter().filter(|c| matches!(c.kind(), "base_clause" | "class_interface_clause")) {
        supertypes.extend(named(clause).into_iter().map(|t| -> Name { base_type_name(lw.text(t)).into() }));
    }
    for member in node.child_by_field_name("body").map(named).unwrap_or_default() {
        match member.kind() {
            "method_declaration" => {
                function(lw, member, FunctionKind::Method);
            }
            "use_declaration" => {
                supertypes.extend(named(member).into_iter().map(|t| -> Name { base_type_name(lw.text(t)).into() }))
            }
            "property_declaration" | "const_declaration" => {
                let ty = member.child_by_field_name("type").map(|t| lw.type_text(t));
                let private = child_of_kind(member, &["visibility_modifier"]).is_some_and(|v| lw.text(v) == "private");
                let is_const = member.kind() == "const_declaration";
                for element in named(member).into_iter().filter(|e| e.kind().ends_with("_element")) {
                    let parts = named(element);
                    let Some(name) = parts.first() else { continue };
                    let init = parts.get(1).map(|v| lw.expr(*v));
                    let field = Field {
                        name: lw.name(*name),
                        ty: ty.clone(),
                        init,
                        annotations: Vec::new(),
                        modifiers: Modifiers { private, public: !private, is_const, ..Default::default() },
                        span: span(element),
                    };
                    lw.type_mut(id).fields.push(field);
                }
            }
            _ => {}
        }
    }
    let annotations = node.child_by_field_name("attributes").map(|a| lw.annotations(a)).unwrap_or_default();
    let decl = lw.type_mut(id);
    decl.supertypes = supertypes;
    decl.annotations = annotations;
    decl.modifiers.public = true;
    lw.end_type();
}
