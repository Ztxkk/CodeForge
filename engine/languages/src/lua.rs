use crate::lower::*;
use crate::{Capabilities, Frontend, Support};
use codeforge_core::{Language, Name};
use codeforge_ir::*;
use tree_sitter::Node;

pub struct Lua;

impl Frontend for Lua {
    fn language(&self) -> Language {
        Language::Lua
    }

    fn grammar(&self, _path: &str) -> tree_sitter::Language {
        tree_sitter_lua::LANGUAGE.into()
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities {
            syntax: Support::Full,
            symbols: Support::Partial,
            control_flow: Support::Full,
            data_flow: Support::Partial,
            cross_file: Support::Partial,
            types: Support::None,
            limitations: &[
                "Metatables are not modelled; methods are resolved by table name within a file",
                "Only `local x = require(\"literal\")` creates a cross-file dependency",
            ],
        }
    }

    fn statement(&self, lw: &mut Lowerer, node: Node, out: &mut Vec<Stmt>) -> bool {
        match node.kind() {
            "variable_declaration" => {
                let inner = named(node).into_iter().next();
                let Some(inner) = inner else { return true };
                let assignment = inner.kind() == "assignment_statement";
                let names = if assignment { child_of_kind(inner, &["variable_list"]) } else { Some(inner) };
                let names = names.map(|n| fields(n, "name")).unwrap_or_default();
                let values = child_of_kind(inner, &["expression_list"]).map(|v| fields(v, "value")).unwrap_or_default();
                if let ([name], [value]) = (names.as_slice(), values.as_slice())
                    && let Some(module) = required(lw, *value)
                {
                    lw.module.imports.push(Import {
                        module,
                        names: Vec::new(),
                        alias: Some(lw.name(*name)),
                        wildcard: false,
                        side_effect: false,
                        deferred: lw.deferred(),
                        span: span(node),
                    });
                    return true;
                }
                if names.len() > values.len() && !values.is_empty() {
                    let init = Some(Expr::new(ExprKind::Sequence(lw.exprs(values)), span(node)));
                    let bindings = names.into_iter().map(|n| lw.binding(n, None)).collect();
                    lw.push_let(out, node, bindings, init, true);
                    return true;
                }
                let mut values = values.into_iter();
                for name in names {
                    let init = values.next().map(|v| lw.expr(v));
                    let bindings = vec![lw.binding(name, None)];
                    lw.push_let(out, node, bindings, init, false);
                }
            }
            "assignment_statement" => {
                let targets = child_of_kind(node, &["variable_list"]).map(|n| fields(n, "name")).unwrap_or_default();
                let values = child_of_kind(node, &["expression_list"]).map(|v| fields(v, "value")).unwrap_or_default();
                let mut values = values.into_iter();
                for target in targets {
                    let value =
                        values.next().map_or_else(|| Expr::new(ExprKind::Other(vec![]), span(node)), |v| lw.expr(v));
                    let target = lw.expr(target);
                    if let ExprKind::Name(name, _) | ExprKind::Member { property: name, .. } = &target.kind {
                        let name = name.clone();
                        lw.name_lambda(&value, &name, target.span);
                    }
                    let kind = ExprKind::Assign { target: Box::new(target), op: None, value: Box::new(value) };
                    lw.push(out, StmtKind::Expr(Expr::new(kind, span(node))), node);
                }
            }
            "function_declaration" => function(lw, node, out),
            "repeat_statement" => {
                // `until c` leaves the loop when `c` holds.
                let body = node.child_by_field_name("body").map(|b| lw.block(b)).unwrap_or_default();
                let cond = node.child_by_field_name("condition").map(|c| {
                    let operand = Box::new(lw.expr(c));
                    Expr::new(ExprKind::Unary { op: UnaryOp::Not, operand }, span(c))
                });
                lw.push(out, StmtKind::Loop(Box::new(simple_loop(LoopKind::DoWhile, cond, body))), node);
            }
            "for_statement" => {
                let body = node.child_by_field_name("body").map(|b| lw.block(b)).unwrap_or_default();
                let Some(clause) = node.child_by_field_name("clause") else { return true };
                let mut l = simple_loop(LoopKind::ForEach, None, body);
                if clause.kind() == "for_numeric_clause" {
                    l.bindings = fields(clause, "name").into_iter().map(|n| lw.binding(n, None)).collect();
                    let range = named(clause).into_iter().skip(1).collect();
                    l.iterable = Some(Expr::new(ExprKind::Other(lw.exprs(range)), span(clause)));
                } else {
                    let names =
                        child_of_kind(clause, &["variable_list"]).map(|n| fields(n, "name")).unwrap_or_default();
                    l.bindings = names.into_iter().map(|n| lw.binding(n, None)).collect();
                    l.iterable = child_of_kind(clause, &["expression_list"]).map(|e| lw.expr(e));
                }
                lw.push(out, StmtKind::Loop(Box::new(l)), node);
            }
            _ => return false,
        }
        true
    }

    fn expression(&self, lw: &mut Lowerer, node: Node) -> Option<Expr> {
        match node.kind() {
            "function_definition" => {
                let params = node.child_by_field_name("parameters").map(named).unwrap_or_default();
                Some(lw.lambda(node, params, node.child_by_field_name("body")))
            }
            "table_constructor" => {
                let mut entries = Vec::new();
                for field in named(node) {
                    let Some(value) = field.child_by_field_name("value") else { continue };
                    let value = lw.expr(value);
                    let key = match field.child_by_field_name("name") {
                        Some(n) if n.kind() == "identifier" => {
                            Expr::new(ExprKind::Literal(Literal::Str(lw.name(n))), span(n))
                        }
                        Some(n) => lw.expr(n),
                        None => Expr::new(ExprKind::Other(vec![]), span(field)),
                    };
                    lw.name_entry(&key, &value);
                    entries.push((key, value));
                }
                Some(Expr::new(ExprKind::Map(entries), span(node)))
            }
            _ => None,
        }
    }
}

fn required(lw: &Lowerer, node: Node) -> Option<Name> {
    if node.kind() != "function_call" || lw.text(node.child_by_field_name("name")?) != "require" {
        return None;
    }
    let argument = named(node.child_by_field_name("arguments")?).into_iter().next()?;
    (argument.kind() == "string").then(|| strip_quotes(lw.text(argument)).into())
}

fn function(lw: &mut Lowerer, node: Node, out: &mut Vec<Stmt>) {
    let Some(name_node) = node.child_by_field_name("name") else { return };
    let is_local = child_of_kind(node, &["local"]).is_some();
    // `function M.f()` and `function M:f()`: treat the table as a type.
    let table = name_node.child_by_field_name("table").map(|t| lw.name(t));
    let short = name_node.child_by_field_name("field").or(name_node.child_by_field_name("method")).unwrap_or(name_node);
    if let Some(table) = &table {
        let known = lw.module.types.iter().position(|t| t.name == *table);
        let id = known.map(|i| i as TypeId).unwrap_or_else(|| {
            let id = lw.begin_type(table.clone(), TypeKind::Object, name_node, None);
            lw.end_type();
            id
        });
        lw.types.push(id);
    }
    let kind = if table.is_some() { FunctionKind::Method } else { FunctionKind::Function };
    let f = lw.begin_function(lw.name(short), kind, node, Some(short));
    let mut params = Vec::new();
    if name_node.kind() == "method_index_expression" {
        params.push(Param {
            bindings: vec![Binding { name: "self".into(), ty: table.clone(), var: None, span: span(short) }],
            ty: table.clone(),
            default: None,
            annotations: Vec::new(),
            variadic: false,
            receiver: true,
            span: span(short),
        });
    }
    for param in node.child_by_field_name("parameters").map(named).unwrap_or_default() {
        params.extend(lw.param(param));
    }
    let function = lw.function_mut(f);
    function.params = params;
    function.modifiers = Modifiers { public: !is_local, private: is_local, ..Default::default() };
    let body = node.child_by_field_name("body").map(|b| lw.block(b)).unwrap_or_default();
    lw.end_function(f, Some(body));
    if table.is_some() {
        lw.types.pop();
    } else {
        lw.push(out, StmtKind::LocalFunction(f), node);
    }
}
