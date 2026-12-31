use crate::lower::*;
use crate::{Capabilities, Frontend, Support};
use codeforge_core::{Language, Name};
use codeforge_ir::*;
use tree_sitter::Node;

pub struct CSharp;

impl Frontend for CSharp {
    fn language(&self) -> Language {
        Language::CSharp
    }

    fn grammar(&self, _path: &str) -> tree_sitter::Language {
        tree_sitter_c_sharp::LANGUAGE.into()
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
                "Types come from declarations and constructors; `var` is inferred from `new` only",
                "LINQ query syntax is kept as an opaque expression",
                "Preprocessor branches are all analysed",
            ],
        }
    }

    fn statement(&self, lw: &mut Lowerer, node: Node, out: &mut Vec<Stmt>) -> bool {
        match node.kind() {
            "using_directive" => {
                let children = named(node);
                let Some(path) = children.last() else { return true };
                let alias = node.child_by_field_name("name").map(|n| lw.name(n));
                lw.module.imports.push(Import {
                    module: lw.name(*path),
                    names: Vec::new(),
                    wildcard: alias.is_none(),
                    alias,
                    side_effect: false,
                    deferred: lw.deferred(),
                    span: span(node),
                });
            }
            "namespace_declaration" | "file_scoped_namespace_declaration" => {
                lw.module.namespace = node.child_by_field_name("name").map(|n| lw.name(n));
                let body = node.child_by_field_name("body").unwrap_or(node);
                for child in named(body).into_iter().filter(|c| Some(*c) != node.child_by_field_name("name")) {
                    lw.stmt(child, out);
                }
            }
            "global_statement" => named(node).into_iter().for_each(|c| lw.stmt(c, out)),
            "class_declaration"
            | "interface_declaration"
            | "struct_declaration"
            | "record_declaration"
            | "enum_declaration" => type_decl(lw, node),
            "local_declaration_statement" => {
                let managed = child_of_kind(node, &["using"]).is_some();
                if let Some(declaration) = child_of_kind(node, &["variable_declaration"]) {
                    variables(lw, declaration, managed, out);
                }
            }
            // `for` initialiser
            "variable_declaration" => variables(lw, node, false, out),
            "using_statement" => {
                let mut inner = Vec::new();
                match child_of_kind(node, &["variable_declaration"]) {
                    Some(declaration) => variables(lw, declaration, true, &mut inner),
                    None => {
                        let body = node.child_by_field_name("body");
                        for child in named(node).into_iter().filter(|c| Some(*c) != body) {
                            lw.stmt(child, &mut inner);
                        }
                    }
                }
                inner.extend(node.child_by_field_name("body").map(|b| lw.block(b)).unwrap_or_default());
                lw.push(out, StmtKind::Block(inner), node);
            }
            "local_function_statement" => {
                let f = method(lw, node, FunctionKind::Function);
                lw.push(out, StmtKind::LocalFunction(f), node);
            }
            "switch_expression" => {
                let children = named(node);
                let subject = children.first().map(|s| lw.expr(*s));
                let mut cases = Vec::new();
                for arm in children.into_iter().filter(|c| c.kind() == "switch_expression_arm") {
                    let parts = named(arm);
                    let (Some(pattern), Some(value)) = (parts.first(), parts.last()) else { continue };
                    let is_default = pattern.kind() == "discard";
                    let labels = if is_default { vec![] } else { vec![lw.expr(*pattern)] };
                    let mut body = Vec::new();
                    lw.stmt(*value, &mut body);
                    let guard = parts.iter().find(|p| p.kind() == "when_clause").map(|g| lw.expr(*g));
                    cases.push(Case {
                        labels,
                        is_default,
                        guard,
                        bindings: vec![],
                        body,
                        falls_through: false,
                        span: span(arm),
                    });
                }
                lw.push(out, StmtKind::Switch { subject, cases }, node);
            }
            _ => return false,
        }
        true
    }

    fn expression(&self, lw: &mut Lowerer, node: Node) -> Option<Expr> {
        let at = span(node);
        let kind = match node.kind() {
            "conditional_access_expression" => {
                let children = named(node);
                let receiver = lw.expr(*children.first()?);
                lw.conditional_receivers.push(receiver);
                let result = children.get(1).map(|n| lw.expr(*n));
                lw.conditional_receivers.pop();
                return result;
            }
            "member_binding_expression" => {
                let object = Box::new(lw.conditional_receivers.last()?.clone());
                ExprKind::Member { object, property: lw.name(node.child_by_field_name("name")?) }
            }
            "is_pattern_expression" => {
                let value = Box::new(lw.expr(node.child_by_field_name("expression")?));
                let pattern = node.child_by_field_name("pattern")?;
                match pattern.child_by_field_name("name") {
                    Some(name) => {
                        let ty = pattern.child_by_field_name("type").map(|t| lw.type_text(t));
                        ExprKind::Bind { bindings: vec![lw.binding(name, ty)], value, destructure: false }
                    }
                    None => ExprKind::Other(vec![*value]),
                }
            }
            "constant_pattern" => return named(node).first().map(|n| lw.expr(*n)),
            // `out var x`, `var (a, b)`
            "declaration_expression" => {
                let names = fields(node, "name");
                let designation = child_of_kind(node, &["parenthesized_variable_designation"]);
                let names =
                    if names.is_empty() { designation.map(|d| fields(d, "name")).unwrap_or_default() } else { names };
                let bindings = names.into_iter().map(|n| lw.binding(n, None)).collect();
                let value = Box::new(Expr::new(ExprKind::Other(vec![]), at));
                ExprKind::Bind { bindings, value, destructure: true }
            }
            "typeof_expression" | "sizeof_expression" | "default_expression" => {
                ExprKind::Literal(Literal::Other(lw.text(node).into()))
            }
            "generic_name" => return named(node).first().map(|n| lw.expr(*n)),
            _ => return None,
        };
        Some(Expr::new(kind, at))
    }
}

fn modifiers(lw: &Lowerer, node: Node) -> Modifiers {
    let mut out = Modifiers::default();
    let mut cursor = node.walk();
    for child in node.children(&mut cursor).filter(|c| c.kind() == "modifier") {
        match lw.text(child) {
            "public" | "protected" | "internal" => out.public = true,
            "private" => out.private = true,
            "static" => out.is_static = true,
            "abstract" => out.is_abstract = true,
            "async" => out.is_async = true,
            "override" => out.is_override = true,
            "readonly" | "const" => out.is_const = true,
            _ => {}
        }
    }
    out
}

/// `type name = value, ...` including deconstruction-free declarators.
fn variables(lw: &mut Lowerer, node: Node, managed: bool, out: &mut Vec<Stmt>) {
    let ty = node.child_by_field_name("type").filter(|t| t.kind() != "implicit_type").map(|t| lw.type_text(t));
    for declarator in named(node).into_iter().filter(|n| n.kind() == "variable_declarator") {
        let Some(name) = declarator.child_by_field_name("name") else { continue };
        let init = named(declarator).into_iter().find(|n| *n != name).map(|v| initializer(lw, v, ty.as_ref()));
        let bindings = vec![lw.binding(name, ty.clone())];
        lw.push_let(out, declarator, bindings, init, false);
        if managed && let Some(Stmt { kind: StmtKind::Let { managed, .. }, .. }) = out.last_mut() {
            *managed = true;
        }
    }
}

/// `Foo x = new(1)` takes its type from the declaration.
fn initializer(lw: &mut Lowerer, node: Node, ty: Option<&Name>) -> Expr {
    let mut value = lw.expr(node);
    if let (ExprKind::New { ty: created, .. }, Some(ty)) = (&mut value.kind, ty)
        && &**created == "?"
    {
        *created = ty.clone();
    }
    value
}

fn method(lw: &mut Lowerer, node: Node, kind: FunctionKind) -> FunctionId {
    let name_node = node.child_by_field_name("name");
    let name = name_node.map_or_else(|| "<accessor>".into(), |n| lw.name(n));
    let f = lw.begin_function(name, kind, node, name_node);
    let params = node.child_by_field_name("parameters").map(|p| parameters(lw, p)).unwrap_or_default();
    let annotations = lw.annotations(node);
    let return_type = node.child_by_field_name("returns").or(node.child_by_field_name("type")).map(|t| lw.type_text(t));
    let mut mods = modifiers(lw, node);
    // Interface members and explicit interface implementations are callable from outside.
    let in_interface = lw.types.last().is_some_and(|t| lw.module.types[*t as usize].kind == TypeKind::Interface);
    mods.public |= in_interface || child_of_kind(node, &["explicit_interface_specifier"]).is_some();
    let mut body = Vec::new();
    // `: base(x)` / `: this(x)`
    if let Some(init) = child_of_kind(node, &["constructor_initializer"]) {
        let args = child_of_kind(init, &["argument_list"]).map(|a| lw.args(a)).unwrap_or_default();
        let call = lw.call_named("super", args, init);
        lw.push(&mut body, StmtKind::Expr(call), init);
    }
    let block = node.child_by_field_name("body");
    let has_body = block.is_some();
    if let Some(block) = block {
        let is_void = return_type.as_deref() == Some("void");
        body.extend(lw.body(block, if is_void { Tail::Discard } else { Tail::Return }));
    }
    let function = lw.function_mut(f);
    function.params = params;
    function.annotations = annotations;
    function.return_type = return_type;
    function.modifiers = mods;
    lw.end_function(f, has_body.then_some(body));
    f
}

/// `params T[] xs` is not wrapped in a parameter node by the grammar.
fn parameters(lw: &mut Lowerer, node: Node) -> Vec<Param> {
    let mut out = Vec::new();
    for child in named(node) {
        if child.kind() == "parameter" {
            out.extend(lw.param(child));
        }
    }
    if let (Some(ty), Some(name)) = (node.child_by_field_name("type"), node.child_by_field_name("name")) {
        let ty = Some(lw.type_text(ty));
        out.push(Param {
            bindings: vec![lw.binding(name, ty.clone())],
            ty,
            default: None,
            annotations: Vec::new(),
            variadic: true,
            receiver: false,
            span: span(name),
        });
    }
    out
}

fn type_decl(lw: &mut Lowerer, node: Node) {
    let kind = match node.kind() {
        "interface_declaration" => TypeKind::Interface,
        "struct_declaration" => TypeKind::Struct,
        "record_declaration" => TypeKind::Record,
        "enum_declaration" => TypeKind::Enum,
        _ => TypeKind::Class,
    };
    let Some(name) = node.child_by_field_name("name") else { return };
    let id = lw.begin_type(lw.name(name), kind, node, Some(name));
    let bases = child_of_kind(node, &["base_list"]).map(named).unwrap_or_default();
    let supertypes = bases.into_iter().map(|b| base_type_name(lw.text(b)).into()).collect();
    let annotations = lw.annotations(node);
    let mods = modifiers(lw, node);
    let decl = lw.type_mut(id);
    decl.supertypes = supertypes;
    decl.annotations = annotations;
    decl.modifiers = mods;
    // Primary constructor parameters are captured like fields.
    if let Some(list) = child_of_kind(node, &["parameter_list"]) {
        for param in parameters(lw, list) {
            for b in param.bindings {
                let modifiers = Modifiers { public: kind == TypeKind::Record, ..Default::default() };
                let field = Field { name: b.name, ty: b.ty, init: None, annotations: vec![], modifiers, span: b.span };
                lw.type_mut(id).fields.push(field);
            }
        }
    }
    for member in node.child_by_field_name("body").map(named).unwrap_or_default() {
        match member.kind() {
            "field_declaration" | "event_field_declaration" => {
                let Some(declaration) = child_of_kind(member, &["variable_declaration"]) else { continue };
                let ty = declaration.child_by_field_name("type").map(|t| lw.type_text(t));
                for declarator in named(declaration).into_iter().filter(|n| n.kind() == "variable_declarator") {
                    let Some(name) = declarator.child_by_field_name("name") else { continue };
                    let init = named(declarator).into_iter().find(|n| *n != name);
                    let init = init.map(|v| initializer(lw, v, ty.as_ref()));
                    let field = Field {
                        name: lw.name(name),
                        ty: ty.clone(),
                        init,
                        annotations: lw.annotations(member),
                        modifiers: modifiers(lw, member),
                        span: span(declarator),
                    };
                    lw.type_mut(id).fields.push(field);
                }
            }
            "property_declaration" => {
                let Some(name) = member.child_by_field_name("name") else { continue };
                let value = member.child_by_field_name("value");
                let computed = value.is_some_and(|v| v.kind() == "arrow_expression_clause");
                let ty = member.child_by_field_name("type").map(|t| lw.type_text(t));
                let init = value.filter(|_| !computed).map(|v| initializer(lw, v, ty.as_ref()));
                let field = Field {
                    name: lw.name(name),
                    ty,
                    init,
                    annotations: lw.annotations(member),
                    modifiers: modifiers(lw, member),
                    span: span(member),
                };
                lw.type_mut(id).fields.push(field);
                // Accessors with code are methods.
                let accessors = member.child_by_field_name("accessors").map(named).unwrap_or_default();
                let bodies = accessors.into_iter().filter_map(|a| a.child_by_field_name("body").map(|b| (a, b)));
                for (at, body) in bodies.chain(value.filter(|_| computed).map(|v| (member, v))) {
                    let f = lw.begin_function(lw.name(name), FunctionKind::Method, at, Some(name));
                    lw.function_mut(f).modifiers.public = true;
                    let body = lw.body(body, Tail::Return);
                    lw.end_function(f, Some(body));
                }
            }
            "method_declaration"
            | "operator_declaration"
            | "conversion_operator_declaration"
            | "destructor_declaration" => {
                method(lw, member, FunctionKind::Method);
            }
            "constructor_declaration" => {
                method(lw, member, FunctionKind::Constructor);
            }
            "enum_member_declaration" => {}
            _ => {
                let mut ignored = Vec::new();
                lw.stmt(member, &mut ignored);
            }
        }
    }
    lw.end_type();
}
