use crate::lower::*;
use crate::{Capabilities, Frontend, Support};
use codeforge_core::{Language, Name};
use codeforge_ir::*;
use tree_sitter::Node;

pub struct Rust;

impl Frontend for Rust {
    fn language(&self) -> Language {
        Language::Rust
    }

    fn grammar(&self, _path: &str) -> tree_sitter::Language {
        tree_sitter_rust::LANGUAGE.into()
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities {
            syntax: Support::Full,
            symbols: Support::Full,
            control_flow: Support::Full,
            data_flow: Support::Partial,
            cross_file: Support::Partial,
            types: Support::Partial,
            limitations: &[
                "Macros are not expanded; their arguments are treated as operands",
                "Trait dispatch, ownership and lifetimes are not modelled",
                "The early exit of the `?` operator is not part of the control-flow graph",
            ],
        }
    }

    fn statement(&self, lw: &mut Lowerer, node: Node, out: &mut Vec<Stmt>) -> bool {
        match node.kind() {
            "use_declaration" => {
                if let Some(argument) = node.child_by_field_name("argument") {
                    let public = child_of_kind(node, &["visibility_modifier"]).is_some();
                    use_tree(lw, argument, String::new(), public);
                }
            }
            "mod_item" => match node.child_by_field_name("body") {
                Some(body) => named(body).into_iter().for_each(|c| lw.stmt(c, out)),
                None => {
                    if let Some(name) = node.child_by_field_name("name") {
                        let module = format!("self::{}", lw.text(name)).into();
                        lw.module.imports.push(Import {
                            module,
                            names: Vec::new(),
                            alias: None,
                            wildcard: false,
                            side_effect: true,
                            deferred: lw.deferred(),
                            span: span(node),
                        });
                    }
                }
            },
            "function_item" | "function_signature_item" => {
                let f = function(lw, node, FunctionKind::Function);
                lw.push(out, StmtKind::LocalFunction(f), node);
            }
            "struct_item" | "enum_item" | "union_item" | "trait_item" => type_item(lw, node),
            "impl_item" => impl_item(lw, node),
            "let_declaration" => {
                let Some(pattern) = node.child_by_field_name("pattern") else { return true };
                let ty = node.child_by_field_name("type").map(|t| lw.type_text(t));
                let init = node.child_by_field_name("value").map(|v| lw.expr(v));
                let mut bindings = lw.pattern_bindings(pattern);
                let destructure = pattern.kind() != "identifier";
                if !destructure && let Some(only) = bindings.first_mut() {
                    only.ty = ty;
                }
                // `let Some(x) = y else { ... }`
                if let Some(otherwise) = node.child_by_field_name("alternative") {
                    let cond = Expr::new(ExprKind::Other(vec![]), span(otherwise));
                    let then = lw.block(otherwise);
                    lw.push(out, StmtKind::If { cond, then, otherwise: None }, otherwise);
                }
                lw.push_let(out, node, bindings, init, destructure);
            }
            "const_item" | "static_item" => {
                let Some(name) = node.child_by_field_name("name") else { return true };
                let ty = node.child_by_field_name("type").map(|t| lw.type_text(t));
                let init = node.child_by_field_name("value").map(|v| lw.expr(v));
                let bindings = vec![lw.binding(name, ty)];
                lw.push_let(out, node, bindings, init, false);
                if let Some(Stmt { kind: StmtKind::Let { persistent, .. }, .. }) = out.last_mut() {
                    *persistent = true;
                }
            }
            "match_expression" => {
                let subject = node.child_by_field_name("value").map(|v| lw.expr(v));
                let mut cases = Vec::new();
                for arm in node.child_by_field_name("body").map(named).unwrap_or_default() {
                    let Some(pattern) = arm.child_by_field_name("pattern") else { continue };
                    let guard_node = pattern.child_by_field_name("condition");
                    let guard = guard_node.map(|g| lw.expr(g));
                    let parts: Vec<_> = named(pattern).into_iter().filter(|p| Some(*p) != guard_node).collect();
                    let bindings: Vec<_> = parts.iter().flat_map(|p| lw.pattern_bindings(*p)).collect();
                    let catches_all = parts.is_empty()
                        || (parts.len() == 1 && parts[0].kind() == "identifier" && bindings.len() == 1);
                    let is_default = catches_all && guard.is_none();
                    let labels = parts.into_iter().map(|p| Expr::new(ExprKind::Other(vec![]), span(p))).collect();
                    let mut body = Vec::new();
                    if let Some(value) = arm.child_by_field_name("value") {
                        if is_block(value.kind()) { body = lw.block(value) } else { lw.stmt(value, &mut body) }
                    }
                    cases.push(Case {
                        labels,
                        is_default,
                        guard,
                        bindings,
                        body,
                        falls_through: false,
                        span: span(arm),
                    });
                }
                // `match` is exhaustive: the last arm takes whatever is left.
                if let Some(last) = cases.last_mut() {
                    last.is_default |= last.guard.is_none();
                }
                lw.push(out, StmtKind::Switch { subject, cases }, node);
            }
            "macro_definition"
            | "attribute_item"
            | "inner_attribute_item"
            | "type_item"
            | "extern_crate_declaration"
            | "associated_type" => {}
            "foreign_mod_item" => {}
            _ => return false,
        }
        true
    }

    fn expression(&self, lw: &mut Lowerer, node: Node) -> Option<Expr> {
        let kind = match node.kind() {
            "let_condition" => {
                let bindings = lw.pattern_bindings(node.child_by_field_name("pattern")?);
                let value = Box::new(lw.expr(node.child_by_field_name("value")?));
                ExprKind::Bind { bindings, value, destructure: true }
            }
            "let_chain" => {
                let mut parts = lw.exprs(named(node)).into_iter();
                let first = parts.next()?;
                return Some(parts.fold(first, |left, right| {
                    let kind = ExprKind::Binary { op: BinaryOp::And, left: Box::new(left), right: Box::new(right) };
                    Expr::new(kind, span(node))
                }));
            }
            "struct_expression" => {
                let ty = node.child_by_field_name("name").map(|n| lw.type_text(n))?;
                let mut args = Vec::new();
                for field in node.child_by_field_name("body").map(named).unwrap_or_default() {
                    let name = field.child_by_field_name("field").or(field.child_by_field_name("name"));
                    let value = field.child_by_field_name("value").or_else(|| named(field).into_iter().last());
                    if let Some(value) = value {
                        args.push(Arg { name: name.map(|n| lw.name(n)), value: lw.expr(value) });
                    }
                }
                ExprKind::New { ty, args }
            }
            "tuple_struct_pattern" | "match_pattern" => ExprKind::Other(vec![]),
            // The body runs when the future is polled, not here.
            "async_block" | "gen_block" => {
                let body = named(node).into_iter().find(|n| is_block(n.kind()));
                return Some(lw.lambda(node, Vec::new(), body));
            }
            _ => return None,
        };
        Some(Expr::new(kind, span(node)))
    }
}

fn use_tree(lw: &mut Lowerer, node: Node, prefix: String, public: bool) {
    let join = |rest: &str| if prefix.is_empty() { rest.to_string() } else { format!("{prefix}::{rest}") };
    match node.kind() {
        "scoped_use_list" => {
            let path = node.child_by_field_name("path").map_or_else(|| prefix.clone(), |p| join(lw.text(p)));
            for item in node.child_by_field_name("list").map(named).unwrap_or_default() {
                use_tree(lw, item, path.clone(), public);
            }
        }
        "use_list" => named(node).into_iter().for_each(|item| use_tree(lw, item, prefix.clone(), public)),
        "use_wildcard" => {
            let path = named(node).first().map_or_else(|| prefix.clone(), |p| join(lw.text(*p)));
            lw.module.imports.push(Import {
                module: path.into(),
                names: Vec::new(),
                alias: None,
                wildcard: true,
                side_effect: public,
                deferred: lw.deferred(),
                span: span(node),
            });
        }
        _ => {
            let (path, alias) = match node.kind() {
                "use_as_clause" => {
                    (node.child_by_field_name("path").unwrap_or(node), node.child_by_field_name("alias"))
                }
                _ => (node, None),
            };
            // `use a::{self}` imports `a`.
            let full = if lw.text(path) == "self" { prefix.clone() } else { join(lw.text(path)) };
            let (module, name) = full.rsplit_once("::").unwrap_or(("", &full));
            let local: Name = alias.map_or_else(|| name.into(), |a| lw.name(a));
            // `use Trait as _` only brings methods into scope.
            let side_effect = public || &*local == "_";
            let names = vec![ImportedName { name: name.into(), local, span: span(node) }];
            lw.module.imports.push(Import {
                module: module.into(),
                names,
                alias: None,
                wildcard: false,
                side_effect,
                deferred: lw.deferred(),
                span: span(node),
            });
        }
    }
}

/// Attributes precede the item as siblings.
fn attributes(lw: &mut Lowerer, node: Node) -> Vec<Annotation> {
    let mut out = Vec::new();
    let mut previous = node.prev_named_sibling();
    while let Some(item) = previous.filter(|p| p.kind() == "attribute_item" || p.is_extra()) {
        if let Some(attribute) = child_of_kind(item, &["attribute"]) {
            let name = named(attribute).first().map_or_else(|| "".into(), |n| lw.type_text(*n));
            let args = attribute.child_by_field_name("arguments").map(|a| lw.args(a)).unwrap_or_default();
            out.push(Annotation { name, args, span: span(item) });
        }
        previous = item.prev_named_sibling();
    }
    out.reverse();
    out
}

fn function(lw: &mut Lowerer, node: Node, kind: FunctionKind) -> FunctionId {
    let name_node = node.child_by_field_name("name");
    let name = name_node.map_or_else(|| "?".into(), |n| lw.name(n));
    let f = lw.begin_function(name, kind, node, name_node);
    let mut params = Vec::new();
    for param in node.child_by_field_name("parameters").map(named).unwrap_or_default() {
        if param.kind() == "self_parameter" {
            params.push(Param {
                bindings: vec![Binding { name: "self".into(), ty: None, var: None, span: span(param) }],
                ty: None,
                default: None,
                annotations: Vec::new(),
                variadic: false,
                receiver: true,
                span: span(param),
            });
        } else if param.kind() != "attribute_item" {
            params.extend(lw.param(param));
        }
    }
    let public = child_of_kind(node, &["visibility_modifier"]).is_some();
    let words = child_of_kind(node, &["function_modifiers"]).map_or("", |m| lw.text(m));
    let is_async = words.contains("async");
    let is_static = !params.iter().any(|p| p.receiver) && kind == FunctionKind::Method;
    let return_type = node.child_by_field_name("return_type").map(|t| lw.type_text(t));
    let annotations = attributes(lw, node);
    let tail = if return_type.is_some() { Tail::Return } else { Tail::Discard };
    let function = lw.function_mut(f);
    function.params = params;
    function.return_type = return_type;
    function.annotations = annotations;
    function.modifiers = Modifiers { public, private: !public, is_async, is_static, ..Default::default() };
    let body = node.child_by_field_name("body").map(|b| lw.body(b, tail));
    lw.end_function(f, body);
    f
}

fn type_item(lw: &mut Lowerer, node: Node) {
    let kind = match node.kind() {
        "enum_item" => TypeKind::Enum,
        "trait_item" => TypeKind::Trait,
        _ => TypeKind::Struct,
    };
    let Some(name_node) = node.child_by_field_name("name") else { return };
    let name = lw.name(name_node);
    // An earlier `impl` block already created the type.
    let id = match lw.module.types.iter().position(|t| t.name == name) {
        Some(i) => {
            lw.types.push(i as TypeId);
            i as TypeId
        }
        None => lw.begin_type(name, kind, node, Some(name_node)),
    };
    let annotations = attributes(lw, node);
    let public = child_of_kind(node, &["visibility_modifier"]).is_some();
    let decl = lw.type_mut(id);
    decl.kind = kind;
    decl.annotations = annotations;
    decl.modifiers = Modifiers { public, private: !public, ..Default::default() };
    decl.span = span(node);
    decl.name_span = span(name_node);
    for member in node.child_by_field_name("body").map(named).unwrap_or_default() {
        match member.kind() {
            "field_declaration" => {
                let Some(name) = member.child_by_field_name("name") else { continue };
                let public = child_of_kind(member, &["visibility_modifier"]).is_some();
                let field = Field {
                    name: lw.name(name),
                    ty: member.child_by_field_name("type").map(|t| lw.type_text(t)),
                    init: None,
                    annotations: Vec::new(),
                    modifiers: Modifiers { public, private: !public, ..Default::default() },
                    span: span(member),
                };
                lw.type_mut(id).fields.push(field);
            }
            "function_item" | "function_signature_item" => {
                let f = function(lw, member, FunctionKind::Method);
                lw.function_mut(f).modifiers.public = true;
                lw.function_mut(f).modifiers.private = false;
                lw.function_mut(f).modifiers.is_abstract = member.kind() == "function_signature_item";
            }
            _ => {}
        }
    }
    lw.end_type();
}

fn impl_item(lw: &mut Lowerer, node: Node) {
    let Some(ty) = node.child_by_field_name("type") else { return };
    let name: Name = base_type_name(lw.text(ty)).into();
    let implemented = node.child_by_field_name("trait").map(|t| -> Name { base_type_name(lw.text(t)).into() });
    let id = match lw.module.types.iter().position(|t| t.name == name) {
        Some(i) => {
            lw.types.push(i as TypeId);
            i as TypeId
        }
        None => lw.begin_type(name, TypeKind::Struct, ty, Some(ty)),
    };
    let is_trait_impl = implemented.is_some();
    lw.type_mut(id).supertypes.extend(implemented);
    for member in node.child_by_field_name("body").map(named).unwrap_or_default() {
        if member.kind() == "function_item" {
            let f = function(lw, member, FunctionKind::Method);
            if is_trait_impl {
                let modifiers = &mut lw.function_mut(f).modifiers;
                (modifiers.public, modifiers.private, modifiers.is_override) = (true, false, true);
            }
        }
    }
    lw.end_type();
}
