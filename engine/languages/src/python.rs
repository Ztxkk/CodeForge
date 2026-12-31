use crate::lower::*;
use crate::{Capabilities, Frontend, Support};
use codeforge_core::{Language, Name};
use codeforge_ir::*;
use tree_sitter::Node;

pub struct Python;

impl Frontend for Python {
    fn language(&self) -> Language {
        Language::Python
    }

    fn grammar(&self, _path: &str) -> tree_sitter::Language {
        tree_sitter_python::LANGUAGE.into()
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
                "Types are inferred from annotations and constructor calls only",
                "Monkey patching, `getattr` dispatch and star imports are not resolved",
            ],
        }
    }

    fn statement(&self, lw: &mut Lowerer, node: Node, out: &mut Vec<Stmt>) -> bool {
        match node.kind() {
            "import_statement" => {
                for item in fields(node, "name") {
                    let (path, alias) = aliased(item);
                    let module = lw.name(path);
                    // `import a.b` binds `a`.
                    let local = alias.map_or_else(|| module.split('.').next().unwrap_or("").into(), |a| lw.name(a));
                    lw.module.imports.push(Import {
                        module,
                        names: Vec::new(),
                        alias: Some(local),
                        wildcard: false,
                        side_effect: false,
                        deferred: lw.deferred(),
                        span: span(item),
                    });
                }
            }
            "import_from_statement" | "future_import_statement" => {
                let module: Name =
                    node.child_by_field_name("module_name").map_or_else(|| "__future__".into(), |m| lw.name(m));
                let mut names = Vec::new();
                for item in fields(node, "name") {
                    let (name, alias) = aliased(item);
                    names.push(ImportedName {
                        name: lw.name(name),
                        local: lw.name(alias.unwrap_or(name)),
                        span: span(item),
                    });
                }
                let wildcard = child_of_kind(node, &["wildcard_import"]).is_some();
                let side_effect = &*module == "__future__";
                lw.module.imports.push(Import {
                    module,
                    names,
                    alias: None,
                    wildcard,
                    side_effect,
                    deferred: lw.deferred(),
                    span: span(node),
                });
            }
            "decorated_definition" => {
                let annotations = lw.annotations(node);
                if let Some(definition) = node.child_by_field_name("definition") {
                    define(lw, definition, annotations, out);
                }
            }
            "function_definition" | "class_definition" => define(lw, node, Vec::new(), out),
            "if_statement" if !lw.type_only && imports_types_only(lw, node) => {
                lw.type_only = true;
                lw.stmt(node, out);
                lw.type_only = false;
            }
            "for_statement" => {
                let bindings = node.child_by_field_name("left").map(|l| lw.pattern_bindings(l)).unwrap_or_default();
                let iterable = node.child_by_field_name("right").map(|r| lw.expr(r));
                let body = node.child_by_field_name("body").map(|b| lw.block(b)).unwrap_or_default();
                let otherwise = node.child_by_field_name("alternative").map(|a| lw.else_body(a)).unwrap_or_default();
                let l = Loop { bindings, iterable, otherwise, ..simple_loop(LoopKind::ForEach, None, body) };
                lw.push(out, StmtKind::Loop(Box::new(l)), node);
            }
            "with_statement" => {
                let mut body = Vec::new();
                let mut swallows = false;
                for item in child_of_kind(node, &["with_clause"]).map(named).unwrap_or_default() {
                    let Some(value) = item.child_by_field_name("value") else { continue };
                    let (value, alias) = match value.kind() {
                        "as_pattern" => (named(value)[0], value.child_by_field_name("alias")),
                        _ => (value, None),
                    };
                    let init = lw.expr(value);
                    // Context managers that continue after the block when it raises.
                    if let ExprKind::Call { callee, .. } = &init.kind {
                        let path = callee.path().unwrap_or_default();
                        swallows |= matches!(
                            path.rsplit('.').next(),
                            Some("suppress" | "raises" | "assertRaises" | "assertRaisesRegex")
                        );
                    }
                    let init = Some(init);
                    let bindings = alias.map(|a| lw.pattern_bindings(a)).unwrap_or_default();
                    let kind = StmtKind::Let {
                        bindings,
                        init,
                        destructure: false,
                        hoisted: true,
                        managed: true,
                        persistent: false,
                    };
                    lw.push(&mut body, kind, item);
                }
                body.extend(node.child_by_field_name("body").map(|b| lw.block(b)).unwrap_or_default());
                let kind = if swallows {
                    let handler =
                        Catch { types: vec![SUPPRESSED.into()], binding: None, body: vec![], span: span(node) };
                    StmtKind::Try(Box::new(Try {
                        resources: vec![],
                        body,
                        catches: vec![handler],
                        otherwise: vec![],
                        finally: None,
                    }))
                } else {
                    StmtKind::Block(body)
                };
                lw.push(out, kind, node);
            }
            "match_statement" => {
                let subject = node.child_by_field_name("subject").map(|s| lw.expr(s));
                let mut cases = Vec::new();
                for clause in node.child_by_field_name("body").map(named).unwrap_or_default() {
                    let patterns: Vec<_> = named(clause).into_iter().filter(|n| n.kind() == "case_pattern").collect();
                    let is_default = patterns.iter().all(|p| lw.text(*p).trim() == "_");
                    let guard = clause.child_by_field_name("guard").map(|g| lw.expr(g));
                    let bindings = patterns.iter().flat_map(|p| lw.pattern_bindings(*p)).collect();
                    let labels = if is_default { vec![] } else { lw.exprs(patterns) };
                    let body = clause.child_by_field_name("consequence").map(|b| lw.block(b)).unwrap_or_default();
                    let is_default = is_default && guard.is_none();
                    cases.push(Case {
                        labels,
                        is_default,
                        guard,
                        bindings,
                        body,
                        falls_through: false,
                        span: span(clause),
                    });
                }
                lw.push(out, StmtKind::Switch { subject, cases }, node);
            }
            "global_statement" | "nonlocal_statement" => {
                let names = named(node).into_iter().map(|n| lw.name(n)).collect();
                lw.push(out, StmtKind::OuterNames(names), node);
            }
            // Python 2 `print x` and `exec x`
            "print_statement" | "exec_statement" => {
                let args = named(node).into_iter().map(|n| Arg { name: None, value: lw.expr(n) }).collect();
                let name = if node.kind() == "exec_statement" { "exec" } else { "print" };
                let call = lw.call_named(name, args, node);
                lw.push(out, StmtKind::Expr(call), node);
            }
            _ => return false,
        }
        true
    }

    fn expression(&self, lw: &mut Lowerer, node: Node) -> Option<Expr> {
        let kind = match node.kind() {
            "dotted_name" => {
                let mut parts = named(node).into_iter();
                let mut expr = lw.expr(parts.next()?);
                for part in parts {
                    let at = span(node);
                    expr = Expr::new(ExprKind::Member { object: Box::new(expr), property: lw.name(part) }, at);
                }
                return Some(expr);
            }
            "named_expression" => {
                let value = lw.expr(node.child_by_field_name("value")?);
                let target = lw.expr(node.child_by_field_name("name")?);
                ExprKind::Assign { target: Box::new(target), op: None, value: Box::new(value) }
            }
            _ => return None,
        };
        Some(Expr::new(kind, span(node)))
    }
}

fn imports_types_only(lw: &Lowerer, node: Node) -> bool {
    node.child_by_field_name("condition").is_some_and(|c| lw.text(c).ends_with("TYPE_CHECKING"))
}

fn aliased(node: Node) -> (Node, Option<Node>) {
    if node.kind() == "aliased_import" {
        (node.child_by_field_name("name").unwrap_or(node), node.child_by_field_name("alias"))
    } else {
        (node, None)
    }
}

fn define(lw: &mut Lowerer, node: Node, annotations: Vec<Annotation>, out: &mut Vec<Stmt>) {
    let Some(name_node) = node.child_by_field_name("name") else { return };
    let name = lw.name(name_node);
    let private = name.starts_with('_') && !name.starts_with("__");
    let visibility = Modifiers { public: !private, private, ..Default::default() };
    if node.kind() == "class_definition" {
        let id = lw.begin_type(name, TypeKind::Class, node, Some(name_node));
        let bases = node.child_by_field_name("superclasses").map(named).unwrap_or_default();
        let bases = bases.into_iter().filter(|b| b.kind() != "keyword_argument");
        let supertypes = bases.map(|b| base_type_name(lw.text(b)).into()).collect();
        let decl = lw.type_mut(id);
        decl.supertypes = supertypes;
        decl.annotations = annotations;
        decl.modifiers = visibility;
        let mut rest = Vec::new();
        for member in node.child_by_field_name("body").map(named).unwrap_or_default() {
            match class_field(lw, member) {
                Some(field) => lw.type_mut(id).fields.push(field),
                None => lw.stmt(member, &mut rest),
            }
        }
        lw.end_type();
        // Statements in a class body run when the class is defined.
        out.extend(rest);
        return;
    }

    // A function directly inside a class body is a method; nested functions are not.
    let in_class = node.parent().map(|p| if p.kind() == "decorated_definition" { p.parent().unwrap_or(p) } else { p });
    let is_method = in_class.and_then(|b| b.parent()).is_some_and(|c| c.kind() == "class_definition");
    let kind = match (is_method, &*name) {
        (true, "__init__") => FunctionKind::Constructor,
        (true, _) => FunctionKind::Method,
        _ => FunctionKind::Function,
    };
    let f = lw.begin_function(name, kind, node, Some(name_node));
    let is_static = annotations.iter().any(|a| &*a.name == "staticmethod");
    let params = node.child_by_field_name("parameters").map(named).unwrap_or_default();
    let mut params: Vec<Param> = params.into_iter().flat_map(|p| lw.param(p)).collect();
    if is_method
        && !is_static
        && let Some(first) = params.first_mut()
    {
        first.receiver = true;
    }
    let return_type = node.child_by_field_name("return_type").map(|t| lw.type_text(t));
    let is_async = child_of_kind(node, &["async"]).is_some();
    let is_abstract = annotations.iter().any(|a| a.name.ends_with("abstractmethod"));
    let function = lw.function_mut(f);
    function.params = params;
    function.return_type = return_type;
    function.modifiers = Modifiers { is_static, is_async, is_abstract, ..visibility };
    function.annotations = annotations;
    let body = node.child_by_field_name("body").map(|b| lw.block(b));
    lw.end_function(f, body);
    if !is_method {
        lw.push(out, StmtKind::LocalFunction(f), node);
    }
}

/// `name = value` or `name: type = value` in a class body.
fn class_field(lw: &mut Lowerer, node: Node) -> Option<Field> {
    let assignment = named(node).into_iter().next().filter(|a| a.kind() == "assignment")?;
    let left = assignment.child_by_field_name("left").filter(|l| l.kind() == "identifier")?;
    let name = lw.name(left);
    Some(Field {
        ty: assignment.child_by_field_name("type").map(|t| lw.type_text(t)),
        init: assignment.child_by_field_name("right").map(|r| lw.expr(r)),
        annotations: Vec::new(),
        modifiers: Modifiers { public: !name.starts_with('_'), is_static: true, ..Default::default() },
        name,
        span: span(assignment),
    })
}
