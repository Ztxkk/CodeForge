//! JavaScript and TypeScript. The TypeScript grammar extends the JavaScript one, so both
//! share this lowering.

use crate::lower::*;
use crate::{Capabilities, Frontend, Support};
use codeforge_core::{Language, Name};
use codeforge_ir::*;
use tree_sitter::Node;

pub struct JavaScript;
pub struct TypeScript;

const JS_LIMITS: &[&str] = &[
    "No type inference beyond constructor calls; dynamic property names are opaque",
    "Prototype manipulation and framework-specific dependency injection are not modelled",
];

impl Frontend for JavaScript {
    fn language(&self) -> Language {
        Language::JavaScript
    }

    fn grammar(&self, _path: &str) -> tree_sitter::Language {
        tree_sitter_javascript::LANGUAGE.into()
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities {
            syntax: Support::Full,
            symbols: Support::Full,
            control_flow: Support::Full,
            data_flow: Support::Full,
            cross_file: Support::Full,
            types: Support::None,
            limitations: JS_LIMITS,
        }
    }

    fn statement(&self, lw: &mut Lowerer, node: Node, out: &mut Vec<Stmt>) -> bool {
        statement(lw, node, out)
    }

    fn expression(&self, lw: &mut Lowerer, node: Node) -> Option<Expr> {
        expression(lw, node)
    }
}

impl Frontend for TypeScript {
    fn language(&self) -> Language {
        Language::TypeScript
    }

    fn grammar(&self, path: &str) -> tree_sitter::Language {
        if path.to_ascii_lowercase().ends_with(".tsx") {
            tree_sitter_typescript::LANGUAGE_TSX.into()
        } else {
            tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into()
        }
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
                "Types come from annotations and constructors; the TypeScript type checker is not reimplemented",
                "Path aliases from tsconfig.json are not resolved",
            ],
        }
    }

    fn statement(&self, lw: &mut Lowerer, node: Node, out: &mut Vec<Stmt>) -> bool {
        statement(lw, node, out)
    }

    fn expression(&self, lw: &mut Lowerer, node: Node) -> Option<Expr> {
        expression(lw, node)
    }
}

fn statement(lw: &mut Lowerer, node: Node, out: &mut Vec<Stmt>) -> bool {
    match node.kind() {
        "import_statement" => {
            lw.type_only = child_of_kind(node, &["type"]).is_some();
            import(lw, node);
            lw.type_only = false;
        }
        "export_statement" => export(lw, node, out),
        "lexical_declaration" | "variable_declaration" => {
            for declarator in named(node).into_iter().filter(|n| n.kind() == "variable_declarator") {
                variable(lw, declarator, node.kind() == "variable_declaration", out);
            }
        }
        "function_declaration" | "generator_function_declaration" | "function_signature" => {
            let Some(name) = node.child_by_field_name("name") else { return true };
            let f = lw.begin_function(lw.name(name), FunctionKind::Function, node, Some(name));
            finish_function(lw, f, node);
            lw.push(out, StmtKind::LocalFunction(f), node);
        }
        "class_declaration" | "abstract_class_declaration" | "interface_declaration" | "enum_declaration" => {
            class(lw, node, out);
        }
        "internal_module" | "module" | "ambient_declaration" => {
            for child in named(node).into_iter().filter(|c| !matches!(c.kind(), "identifier" | "string")) {
                lw.stmt(child, out);
            }
        }
        "type_alias_declaration" | "import_alias" => {}
        "debugger_statement" => {
            let call = lw.call_named("debugger", Vec::new(), node);
            lw.push(out, StmtKind::Expr(call), node);
        }
        // Fields are called `handler` and `finalizer` here, but the clause kinds are the shared ones.
        _ => return false,
    }
    true
}

fn import(lw: &mut Lowerer, node: Node) {
    let Some(source) = node.child_by_field_name("source") else { return };
    let module: Name = strip_quotes(lw.text(source)).into();
    let mut item = Import {
        module,
        names: Vec::new(),
        alias: None,
        wildcard: false,
        side_effect: false,
        deferred: lw.deferred(),
        span: span(node),
    };
    let Some(clause) = child_of_kind(node, &["import_clause"]) else {
        item.side_effect = true;
        lw.module.imports.push(item);
        return;
    };
    for part in named(clause) {
        match part.kind() {
            "identifier" => {
                item.names.push(ImportedName { name: "default".into(), local: lw.name(part), span: span(part) })
            }
            "namespace_import" => item.alias = named(part).first().map(|n| lw.name(*n)),
            "named_imports" => {
                for spec in named(part) {
                    let Some(name) = spec.child_by_field_name("name") else { continue };
                    let local = spec.child_by_field_name("alias").unwrap_or(name);
                    item.names.push(ImportedName { name: lw.name(name), local: lw.name(local), span: span(spec) });
                }
            }
            _ => {}
        }
    }
    lw.module.imports.push(item);
}

fn export(lw: &mut Lowerer, node: Node, out: &mut Vec<Stmt>) {
    if let Some(source) = node.child_by_field_name("source") {
        let module = strip_quotes(lw.text(source)).into();
        let clause = child_of_kind(node, &["export_clause"]).map(named).unwrap_or_default();
        let names = clause.iter().filter_map(|s| s.child_by_field_name("name")).map(|n| ImportedName {
            name: lw.name(n),
            // Re-exports bind nothing locally.
            local: "".into(),
            span: span(n),
        });
        let import = Import {
            module,
            names: names.collect(),
            alias: None,
            wildcard: false,
            side_effect: true,
            deferred: lw.deferred(),
            span: span(node),
        };
        lw.module.imports.push(import);
        return;
    }
    let (types, functions) = (lw.module.types.len(), lw.module.functions.len());
    for child in named(node) {
        match child.kind() {
            "export_clause" => {
                // Exporting counts as a use of the local name.
                let names = named(child).into_iter().filter_map(|s| s.child_by_field_name("name")).collect();
                let names = lw.exprs(names);
                if names.is_empty() {
                    continue;
                }
                lw.push(out, StmtKind::Expr(Expr::new(ExprKind::Other(names), span(child))), child);
            }
            "decorator" => {}
            _ => lw.stmt(child, out),
        }
    }
    let top = lw.module.functions[functions..].iter().map(|f| f.parent).next().flatten();
    for function in &mut lw.module.functions[functions..] {
        function.modifiers.public |= function.parent == top && function.owner.is_none();
    }
    for ty in lw.module.types[types..].iter_mut().filter(|t| t.outer.is_none()) {
        ty.modifiers.public = true;
    }
}

/// `require("m")`, optionally followed by a property access.
fn required_module<'s>(lw: &Lowerer<'s>, node: Node) -> Option<(&'s str, Option<Name>)> {
    match node.kind() {
        "call_expression" if lw.text(node.child_by_field_name("function")?) == "require" => {
            let argument = named(node.child_by_field_name("arguments")?).into_iter().next()?;
            (argument.kind() == "string").then(|| (strip_quotes(lw.text(argument)), None))
        }
        "member_expression" => {
            let (module, None) = required_module(lw, node.child_by_field_name("object")?)? else { return None };
            Some((module, Some(lw.name(node.child_by_field_name("property")?))))
        }
        _ => None,
    }
}

fn variable(lw: &mut Lowerer, node: Node, hoisted: bool, out: &mut Vec<Stmt>) {
    let Some(pattern) = node.child_by_field_name("name") else { return };
    let value = node.child_by_field_name("value");
    let is_flat = pattern.kind() != "object_pattern"
        || named(pattern).iter().all(|p| {
            let target = if p.kind() == "pair_pattern" { p.child_by_field_name("value") } else { Some(*p) };
            target.is_some_and(|t| matches!(t.kind(), "identifier" | "shorthand_property_identifier_pattern"))
        });
    if let Some((module, member)) = value.filter(|_| is_flat).and_then(|v| required_module(lw, v)) {
        let mut item = Import {
            module: module.into(),
            names: Vec::new(),
            alias: None,
            wildcard: false,
            side_effect: false,
            deferred: lw.deferred(),
            span: span(node),
        };
        match (pattern.kind(), member) {
            ("identifier", None) => item.alias = Some(lw.name(pattern)),
            ("identifier", Some(name)) => {
                item.names.push(ImportedName { name, local: lw.name(pattern), span: span(pattern) })
            }
            _ => {
                for part in named(pattern) {
                    let (name, local) = match part.kind() {
                        "pair_pattern" => (part.child_by_field_name("key"), part.child_by_field_name("value")),
                        _ => (Some(part), Some(part)),
                    };
                    if let (Some(name), Some(local)) = (name, local) {
                        item.names.push(ImportedName { name: lw.name(name), local: lw.name(local), span: span(part) });
                    }
                }
            }
        }
        lw.module.imports.push(item);
        return;
    }
    let ty = node.child_by_field_name("type").map(|t| lw.type_text(t));
    let init = value.map(|v| lw.expr(v));
    let mut bindings = lw.pattern_bindings(pattern);
    let destructure = pattern.kind() != "identifier";
    if !destructure && let Some(only) = bindings.first_mut() {
        only.ty = ty;
    }
    lw.push_let(out, node, bindings, init, destructure);
    if hoisted && let Some(Stmt { kind: StmtKind::Let { hoisted, .. }, .. }) = out.last_mut() {
        *hoisted = true;
    }
}

fn finish_function(lw: &mut Lowerer, f: FunctionId, node: Node) {
    let params = node.child_by_field_name("parameters").map(named).unwrap_or_default();
    let params = params.into_iter().flat_map(|p| lw.param(p)).collect();
    let return_type = node.child_by_field_name("return_type").map(|t| lw.type_text(t));
    let is_async = child_of_kind(node, &["async"]).is_some();
    let function = lw.function_mut(f);
    function.params = params;
    function.return_type = return_type;
    function.modifiers.is_async = is_async;
    let body = node.child_by_field_name("body").map(|b| lw.block(b));
    lw.end_function(f, body);
}

fn method(lw: &mut Lowerer, node: Node, annotations: Vec<Annotation>) -> FunctionId {
    let name_node = node.child_by_field_name("name");
    let name: Name = name_node.map_or_else(|| "<computed>".into(), |n| lw.name(n));
    let is_constructor = &*name == "constructor";
    let kind = if is_constructor { FunctionKind::Constructor } else { FunctionKind::Method };
    let f = lw.begin_function(name.clone(), kind, node, name_node);
    let access = child_of_kind(node, &["accessibility_modifier"]).map_or("", |a| lw.text(a));
    let private = access == "private" || name.starts_with('#');
    let is_static = child_of_kind(node, &["static"]).is_some();
    let is_abstract = node.kind().contains("signature");
    let is_override = child_of_kind(node, &["override_modifier"]).is_some();
    let function = lw.function_mut(f);
    function.annotations = annotations;
    function.modifiers =
        Modifiers { public: !private, private, is_static, is_abstract, is_override, ..Default::default() };
    finish_function(lw, f, node);
    f
}

fn class(lw: &mut Lowerer, node: Node, out: &mut Vec<Stmt>) {
    let name_node = node.child_by_field_name("name");
    let name = name_node.map_or_else(|| "<anonymous>".into(), |n| lw.name(n));
    let kind = match node.kind() {
        "interface_declaration" => TypeKind::Interface,
        "enum_declaration" => TypeKind::Enum,
        _ => TypeKind::Class,
    };
    let id = lw.begin_type(name, kind, node, name_node);
    let mut supertypes: Vec<Name> = Vec::new();
    if let Some(heritage) = child_of_kind(node, &["class_heritage", "extends_type_clause"]) {
        // JavaScript: `extends expr`; TypeScript: clauses
        let mut parts = Vec::new();
        for part in named(heritage) {
            if part.kind().ends_with("_clause") { parts.extend(named(part)) } else { parts.push(part) }
        }
        let parts = parts.into_iter().filter(|p| p.kind() != "type_arguments");
        supertypes.extend(parts.map(|p| base_type_name(lw.text(p)).into()));
    }
    // `export` puts the decorators of a class on the export statement.
    let mut annotations = lw.annotations(node);
    if let Some(parent) = node.parent().filter(|p| p.kind() == "export_statement") {
        annotations.extend(lw.annotations(parent));
    }
    let decl = lw.type_mut(id);
    decl.supertypes = supertypes;
    decl.annotations = annotations;
    let mut decorators: Vec<Annotation> = Vec::new();
    for member in node.child_by_field_name("body").map(named).unwrap_or_default() {
        match member.kind() {
            "decorator" => {
                let annotation = lw.annotation(member);
                decorators.push(annotation);
            }
            "method_definition" | "method_signature" | "abstract_method_signature" => {
                let mut annotations = std::mem::take(&mut decorators);
                annotations.extend(lw.annotations(member));
                let f = method(lw, member, annotations);
                constructor_fields(lw, id, f, member);
            }
            "public_field_definition" | "field_definition" | "property_signature" => {
                let name = member.child_by_field_name("name").or_else(|| member.child_by_field_name("property"));
                let Some(name) = name else { continue };
                let init = member.child_by_field_name("value").map(|v| lw.expr(v));
                let field_name = lw.name(name);
                if let Some(init) = &init {
                    lw.name_lambda(init, &field_name, span(name));
                }
                let access = child_of_kind(member, &["accessibility_modifier"]).map_or("", |a| lw.text(a));
                let private = access == "private" || field_name.starts_with('#');
                let mut annotations = std::mem::take(&mut decorators);
                annotations.extend(lw.annotations(member));
                let field = Field {
                    name: field_name,
                    ty: member.child_by_field_name("type").map(|t| lw.type_text(t)),
                    init,
                    annotations,
                    modifiers: Modifiers {
                        public: !private,
                        private,
                        is_static: child_of_kind(member, &["static"]).is_some(),
                        is_const: child_of_kind(member, &["readonly"]).is_some(),
                        ..Default::default()
                    },
                    span: span(member),
                };
                lw.type_mut(id).fields.push(field);
            }
            "class_static_block" => {
                if let Some(body) = member.child_by_field_name("body") {
                    lw.stmt(body, out);
                }
            }
            _ => {}
        }
    }
    lw.end_type();
}

/// TypeScript parameter properties: `constructor(private readonly db: Db)`.
fn constructor_fields(lw: &mut Lowerer, id: TypeId, f: FunctionId, node: Node) {
    if lw.module.functions[f as usize].kind != FunctionKind::Constructor {
        return;
    }
    for param in node.child_by_field_name("parameters").map(named).unwrap_or_default() {
        let modifier = child_of_kind(param, &["accessibility_modifier", "readonly"]);
        let (Some(modifier), Some(name)) = (modifier, param.child_by_field_name("pattern")) else { continue };
        let private = lw.text(modifier) == "private";
        let field = Field {
            name: lw.name(name),
            ty: param.child_by_field_name("type").map(|t| lw.type_text(t)),
            init: None,
            annotations: Vec::new(),
            modifiers: Modifiers { private, public: !private, ..Default::default() },
            span: span(param),
        };
        lw.type_mut(id).fields.push(field);
    }
}

fn expression(lw: &mut Lowerer, node: Node) -> Option<Expr> {
    match node.kind() {
        "class" | "class_expression" => {
            let mut rest = Vec::new();
            class(lw, node, &mut rest);
            Some(Expr::new(ExprKind::Block(rest), span(node)))
        }
        // Object literal method
        "method_definition" => {
            let params = node.child_by_field_name("parameters").map(named).unwrap_or_default();
            let value = lw.lambda(node, params, node.child_by_field_name("body"));
            if let Some(name) = node.child_by_field_name("name") {
                let text = lw.name(name);
                lw.name_lambda(&value, &text, span(name));
            }
            Some(value)
        }
        // JSX: attributes and children are operands. `dangerouslySetInnerHTML` becomes an
        // assignment so that rules can treat it like `innerHTML`.
        "jsx_attribute" => {
            let children = named(node);
            let (Some(name), Some(value)) = (children.first(), children.get(1)) else {
                return Some(Expr::new(ExprKind::Other(vec![]), span(node)));
            };
            let value = lw.expr(*value);
            let object = Box::new(Expr::new(ExprKind::Name("jsx".into(), None), span(*name)));
            let target = Expr::new(ExprKind::Member { object, property: lw.name(*name) }, span(*name));
            let kind = ExprKind::Assign { target: Box::new(target), op: None, value: Box::new(value) };
            Some(Expr::new(kind, span(node)))
        }
        "jsx_text" | "jsx_closing_element" | "jsx_namespace_name" => {
            Some(Expr::new(ExprKind::Other(vec![]), span(node)))
        }
        "jsx_opening_element" | "jsx_self_closing_element" => {
            // The element name is a use of the component.
            let children = named(node);
            Some(Expr::new(ExprKind::Other(lw.exprs(children)), span(node)))
        }
        _ => None,
    }
}
