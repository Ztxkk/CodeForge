use crate::lower::*;
use crate::{Capabilities, Frontend, Support};
use codeforge_core::Language;
use codeforge_ir::*;
use tree_sitter::Node;

pub struct Java;

impl Frontend for Java {
    fn language(&self) -> Language {
        Language::Java
    }

    fn grammar(&self, _path: &str) -> tree_sitter::Language {
        tree_sitter_java::LANGUAGE.into()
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
                "Types come from declarations and constructors; generics and overloads are resolved by name and arity only",
                "Reflection and dependency-injection containers are not modelled",
            ],
        }
    }

    fn statement(&self, lw: &mut Lowerer, node: Node, out: &mut Vec<Stmt>) -> bool {
        match node.kind() {
            "package_declaration" => {
                lw.module.namespace = named(node).last().map(|n| lw.name(*n));
            }
            "import_declaration" => import(lw, node),
            "class_declaration"
            | "interface_declaration"
            | "enum_declaration"
            | "record_declaration"
            | "annotation_type_declaration" => type_decl(lw, node),
            "local_variable_declaration" => {
                let ty = node.child_by_field_name("type").map(|t| lw.type_text(t));
                for declarator in fields(node, "declarator") {
                    let Some(name) = declarator.child_by_field_name("name") else { continue };
                    let init = declarator.child_by_field_name("value").map(|v| lw.expr(v));
                    let bindings = vec![lw.binding(name, ty.clone())];
                    lw.push_let(out, declarator, bindings, init, false);
                }
            }
            "explicit_constructor_invocation" => {
                let args = node.child_by_field_name("arguments").map(|a| lw.args(a)).unwrap_or_default();
                let call = lw.call_named("super", args, node);
                lw.push(out, StmtKind::Expr(call), node);
            }
            "switch_expression" => {
                let stmt = switch(lw, node);
                lw.push(out, stmt, node);
            }
            _ => return false,
        }
        true
    }

    fn expression(&self, lw: &mut Lowerer, node: Node) -> Option<Expr> {
        let kind = match node.kind() {
            "instanceof_expression" => {
                let left = lw.expr(node.child_by_field_name("left")?);
                match node.child_by_field_name("name") {
                    // `x instanceof Foo f`
                    Some(name) => {
                        let ty = node.child_by_field_name("right").map(|t| lw.type_text(t));
                        ExprKind::Bind {
                            bindings: vec![lw.binding(name, ty)],
                            value: Box::new(left),
                            destructure: false,
                        }
                    }
                    None => ExprKind::Other(vec![left]),
                }
            }
            "object_creation_expression" => {
                // Anonymous class body
                if let Some(body) = child_of_kind(node, &["class_body"]) {
                    let ty = node.child_by_field_name("type").map(|t| lw.type_text(t));
                    let name = format!("{}$anonymous", base_type_name(ty.as_deref().unwrap_or("Object")));
                    let id = lw.begin_type(name.into(), TypeKind::Class, node, None);
                    lw.type_mut(id).supertypes = ty.iter().map(|t| base_type_name(t).into()).collect();
                    members(lw, id, body);
                    lw.end_type();
                }
                return None;
            }
            _ => return None,
        };
        Some(Expr::new(kind, span(node)))
    }
}

fn import(lw: &mut Lowerer, node: Node) {
    let children = named(node);
    let Some(path) = children.first() else { return };
    let text = lw.name(*path);
    let wildcard = children.iter().any(|c| c.kind() == "asterisk");
    let (module, names) = if wildcard {
        (text, Vec::new())
    } else {
        // `import a.b.C` binds C from package a.b.
        let (module, name) = text.rsplit_once('.').unwrap_or(("", &text));
        (module.into(), vec![ImportedName { name: name.into(), local: name.into(), span: span(node) }])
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

pub fn modifiers(lw: &Lowerer, node: Node) -> Modifiers {
    let mut out = Modifiers::default();
    if let Some(list) = child_of_kind(node, &["modifiers"]) {
        let mut cursor = list.walk();
        for word in list.children(&mut cursor) {
            match lw.text(word) {
                "public" | "protected" => out.public = true,
                "private" => out.private = true,
                "static" => out.is_static = true,
                "abstract" => out.is_abstract = true,
                "final" => out.is_const = true,
                "@Override" => out.is_override = true,
                _ => {}
            }
        }
    }
    out
}

fn type_decl(lw: &mut Lowerer, node: Node) {
    let kind = match node.kind() {
        "interface_declaration" | "annotation_type_declaration" => TypeKind::Interface,
        "enum_declaration" => TypeKind::Enum,
        "record_declaration" => TypeKind::Record,
        _ => TypeKind::Class,
    };
    let Some(name) = node.child_by_field_name("name") else { return };
    let id = lw.begin_type(lw.name(name), kind, node, Some(name));
    let mut supertypes = Vec::new();
    for clause in ["superclass", "super_interfaces", "extends_interfaces"] {
        for child in child_of_kind(node, &[clause]).map(named).unwrap_or_default() {
            let list = if child.kind() == "type_list" { named(child) } else { vec![child] };
            supertypes.extend(list.into_iter().map(|t| base_type_name(lw.text(t)).into()));
        }
    }
    lw.type_mut(id).supertypes = supertypes;
    lw.type_mut(id).modifiers = modifiers(lw, node);
    let annotations = lw.annotations(node);
    lw.type_mut(id).annotations = annotations;
    if kind == TypeKind::Record {
        for param in node.child_by_field_name("parameters").map(named).unwrap_or_default() {
            for p in lw.param(param) {
                for b in p.bindings {
                    let field = Field {
                        name: b.name,
                        ty: b.ty,
                        init: None,
                        annotations: p.annotations.clone(),
                        modifiers: Modifiers { public: true, is_const: true, ..Default::default() },
                        span: b.span,
                    };
                    lw.type_mut(id).fields.push(field);
                }
            }
        }
    }
    if let Some(body) = node.child_by_field_name("body") {
        members(lw, id, body);
    }
    lw.end_type();
}

fn members(lw: &mut Lowerer, id: TypeId, body: Node) {
    let in_interface = lw.module.types[id as usize].kind == TypeKind::Interface;
    for member in named(body) {
        match member.kind() {
            "field_declaration" | "constant_declaration" => {
                let ty = member.child_by_field_name("type").map(|t| lw.type_text(t));
                let mut mods = modifiers(lw, member);
                mods.public |= in_interface;
                for declarator in fields(member, "declarator") {
                    let Some(name) = declarator.child_by_field_name("name") else { continue };
                    let init = declarator.child_by_field_name("value").map(|v| lw.expr(v));
                    let annotations = lw.annotations(member);
                    let field = Field {
                        name: lw.name(name),
                        ty: ty.clone(),
                        init,
                        annotations,
                        modifiers: mods,
                        span: span(declarator),
                    };
                    lw.type_mut(id).fields.push(field);
                }
            }
            "method_declaration" | "constructor_declaration" | "compact_constructor_declaration" => {
                method(lw, member, in_interface);
            }
            "static_initializer" | "block" => {
                let f = lw.begin_function("<init>".into(), FunctionKind::Method, member, None);
                lw.function_mut(f).modifiers.is_static = member.kind() == "static_initializer";
                let block = child_of_kind(member, &["block"]).unwrap_or(member);
                let body = lw.block(block);
                lw.end_function(f, Some(body));
            }
            "enum_body_declarations" => members(lw, id, member),
            "enum_constant" => {
                let field = Field {
                    name: member.child_by_field_name("name").map_or_else(|| "".into(), |n| lw.name(n)),
                    ty: None,
                    init: None,
                    annotations: Vec::new(),
                    modifiers: Modifiers { public: true, is_const: true, is_static: true, ..Default::default() },
                    span: span(member),
                };
                lw.type_mut(id).fields.push(field);
                if let Some(body) = member.child_by_field_name("body") {
                    members(lw, id, body);
                }
            }
            _ => {
                let mut ignored = Vec::new();
                lw.stmt(member, &mut ignored);
            }
        }
    }
}

fn method(lw: &mut Lowerer, node: Node, in_interface: bool) {
    let Some(name) = node.child_by_field_name("name") else { return };
    let kind = if node.kind() == "method_declaration" { FunctionKind::Method } else { FunctionKind::Constructor };
    let f = lw.begin_function(lw.name(name), kind, node, Some(name));
    let params = node.child_by_field_name("parameters").map(named).unwrap_or_default();
    let params = params.into_iter().flat_map(|p| spread_type(lw, p)).collect();
    let mut mods = modifiers(lw, node);
    mods.public |= in_interface;
    let annotations = lw.annotations(node);
    let return_type = node.child_by_field_name("type").map(|t| lw.type_text(t));
    let function = lw.function_mut(f);
    function.params = params;
    function.modifiers = mods;
    function.annotations = annotations;
    function.return_type = return_type;
    let body = node.child_by_field_name("body").map(|b| lw.block(b));
    lw.end_function(f, body);
}

/// `int... xs` has no `type` field.
fn spread_type(lw: &mut Lowerer, node: Node) -> Vec<Param> {
    let mut params = lw.param(node);
    if node.kind() == "spread_parameter"
        && let Some(ty) = named(node).into_iter().find(|n| n.kind() != "modifiers" && n.kind() != "variable_declarator")
    {
        for p in &mut params {
            p.ty = Some(format!("{}[]", lw.type_text(ty)).into());
        }
    }
    params
}

/// Both `switch` forms. Arrow cases never fall through.
fn switch(lw: &mut Lowerer, node: Node) -> StmtKind {
    let subject = node.child_by_field_name("condition").map(|s| lw.expr(s));
    let mut cases = Vec::new();
    for group in node.child_by_field_name("body").map(named).unwrap_or_default() {
        let mut case = Case {
            labels: Vec::new(),
            is_default: false,
            guard: None,
            bindings: Vec::new(),
            body: Vec::new(),
            falls_through: group.kind() == "switch_block_statement_group",
            span: span(group),
        };
        for child in named(group) {
            if child.kind() != "switch_label" {
                lw.stmt(child, &mut case.body);
                continue;
            }
            for label in named(child) {
                match label.kind() {
                    "guard" => case.guard = named(label).first().map(|g| lw.expr(*g)),
                    kind if kind.ends_with("pattern") => {
                        case.labels.push(Expr::new(ExprKind::Other(vec![]), span(label)));
                        let bindings = named(label).into_iter().filter(|n| n.kind() == "identifier");
                        case.bindings.extend(bindings.map(|n| lw.binding(n, None)));
                    }
                    _ => {
                        let value = lw.expr(label);
                        case.labels.push(value);
                    }
                }
            }
        }
        case.is_default = case.labels.is_empty();
        cases.push(case);
    }
    StmtKind::Switch { subject, cases }
}
