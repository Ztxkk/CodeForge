//! C and C++. The C++ grammar extends the C grammar, so one lowering covers both.

use crate::lower::*;
use crate::{Capabilities, Frontend, Support};
use codeforge_core::{Language, Name};
use codeforge_ir::*;
use tree_sitter::Node;

pub struct C;
pub struct Cpp;

impl Frontend for C {
    fn language(&self) -> Language {
        Language::C
    }

    fn grammar(&self, _path: &str) -> tree_sitter::Language {
        tree_sitter_c::LANGUAGE.into()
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
                "The preprocessor is not run: macros are not expanded and all #if branches are analysed",
                "No alias analysis; writes through pointers are tracked by variable name only",
                "Calls through function pointers are not resolved",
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

impl Frontend for Cpp {
    fn language(&self) -> Language {
        Language::Cpp
    }

    fn grammar(&self, _path: &str) -> tree_sitter::Language {
        tree_sitter_cpp::LANGUAGE.into()
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities {
            limitations: &[
                "The preprocessor is not run: macros are not expanded and all #if branches are analysed",
                "Templates are analysed once, uninstantiated; overloads are resolved by name and arity",
                "No alias analysis; destructors and operator overloads are not modelled as calls",
            ],
            ..C.capabilities()
        }
    }

    fn statement(&self, lw: &mut Lowerer, node: Node, out: &mut Vec<Stmt>) -> bool {
        statement(lw, node, out)
    }

    fn expression(&self, lw: &mut Lowerer, node: Node) -> Option<Expr> {
        expression(lw, node)
    }
}

/// Follows a declarator (`*name[10]`, `(*fp)(int)`, `&ref`) to the declared identifier.
pub fn declarator_name(node: Node) -> Option<Node> {
    let mut node = node;
    loop {
        match node.kind() {
            "identifier"
            | "field_identifier"
            | "type_identifier"
            | "qualified_identifier"
            | "destructor_name"
            | "operator_name"
            | "structured_binding_declarator" => return Some(node),
            "abstract_pointer_declarator"
            | "abstract_reference_declarator"
            | "abstract_array_declarator"
            | "abstract_function_declarator" => return None,
            _ => {
                node = node.child_by_field_name("declarator").or_else(|| {
                    named(node)
                        .into_iter()
                        .find(|n| n.kind().ends_with("identifier") || n.kind().ends_with("declarator"))
                })?;
            }
        }
    }
}

/// Finds the function declarator of a declaration, unless the name is a function pointer.
fn function_declarator(node: Node) -> Option<Node> {
    let mut node = node;
    loop {
        if node.kind() == "function_declarator" {
            let inner = node.child_by_field_name("declarator")?;
            return (inner.kind() != "parenthesized_declarator").then_some(node);
        }
        if !matches!(node.kind(), "pointer_declarator" | "reference_declarator") {
            return None;
        }
        node = node.child_by_field_name("declarator").or_else(|| named(node).into_iter().next_back())?;
    }
}

/// Adds pointer and array parts of the declarator to the base type: `char *`, `char[10]`.
pub fn declared_type(lw: &Lowerer, base: &str, declarator: Node) -> Name {
    let mut ty = base.to_string();
    let mut node = Some(declarator);
    while let Some(n) = node {
        match n.kind() {
            "pointer_declarator" => ty.push('*'),
            "reference_declarator" => ty.push('&'),
            "array_declarator" => {
                let size = n.child_by_field_name("size").map_or("", |s| lw.text(s));
                ty.push_str(&format!("[{size}]"));
            }
            _ => {}
        }
        node = n.child_by_field_name("declarator");
    }
    ty.into()
}

fn modifiers(lw: &Lowerer, node: Node) -> Modifiers {
    let mut out = Modifiers { public: true, ..Default::default() };
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        match lw.text(child) {
            // File-local linkage
            "static" => (out.is_static, out.public) = (true, false),
            "const" | "constexpr" => out.is_const = true,
            _ => {}
        }
    }
    out
}

fn statement(lw: &mut Lowerer, node: Node, out: &mut Vec<Stmt>) -> bool {
    match node.kind() {
        "preproc_include" => {
            let Some(path) = node.child_by_field_name("path") else { return true };
            let module = lw.text(path).trim_matches(['"', '<', '>']).into();
            lw.module.imports.push(Import {
                module,
                names: Vec::new(),
                alias: None,
                wildcard: true,
                // System headers cannot be resolved inside the project.
                side_effect: path.kind() == "system_lib_string",
                deferred: lw.deferred(),
                span: span(node),
            });
        }
        "function_definition" => function(lw, node, out),
        "declaration" => declaration(lw, node, out),
        "type_definition" | "struct_specifier" | "union_specifier" | "class_specifier" | "enum_specifier" => {
            for specifier in std::iter::once(node).chain(node.child_by_field_name("type")) {
                type_decl(lw, specifier, node.child_by_field_name("declarator"));
            }
        }
        "namespace_definition" => {
            if lw.module.namespace.is_none() {
                let name = node.child_by_field_name("name").map(|n| lw.text(n).replace("::", "."));
                lw.module.namespace = name.map(Name::from);
            }
            for child in node.child_by_field_name("body").map(named).unwrap_or_default() {
                lw.stmt(child, out);
            }
        }
        "linkage_specification" => {
            if let Some(body) = node.child_by_field_name("body") {
                if is_block(body.kind()) {
                    named(body).into_iter().for_each(|c| lw.stmt(c, out));
                } else {
                    lw.stmt(body, out);
                }
            }
        }
        "template_declaration" => {
            for child in named(node).into_iter().filter(|c| c.kind() != "template_parameter_list") {
                lw.stmt(child, out);
            }
        }
        // Conditional compilation: declarations are analysed in place, statements as an
        // `if` whose condition is unknown.
        "preproc_ifdef" | "preproc_if" | "preproc_elif" | "preproc_elifdef" => {
            let skip = [node.child_by_field_name("name"), node.child_by_field_name("condition")];
            let alternative = node.child_by_field_name("alternative");
            let children: Vec<_> =
                named(node).into_iter().filter(|c| !skip.contains(&Some(*c)) && Some(*c) != alternative).collect();
            let at_file_level = !has_ancestor(node, "compound_statement");
            let mut then = Vec::new();
            children.into_iter().for_each(|c| lw.stmt(c, &mut then));
            let mut otherwise = Vec::new();
            match alternative {
                Some(a) if a.kind() == "preproc_else" => named(a).into_iter().for_each(|c| lw.stmt(c, &mut otherwise)),
                Some(a) => lw.stmt(a, &mut otherwise),
                None => {}
            }
            if at_file_level || then.iter().chain(&otherwise).any(|s| matches!(s.kind, StmtKind::Let { .. })) {
                // Keep declarations visible to the code that follows.
                out.append(&mut then);
                out.append(&mut otherwise);
            } else {
                let cond = Expr::new(ExprKind::Other(vec![]), span(node));
                lw.push(out, StmtKind::If { cond, then, otherwise: Some(otherwise) }, node);
            }
        }
        "using_declaration"
        | "alias_declaration"
        | "static_assert_declaration"
        | "friend_declaration"
        | "access_specifier" => {}
        kind if kind.starts_with("preproc_") => {}
        _ => return false,
    }
    true
}

fn has_ancestor(node: Node, kind: &str) -> bool {
    let mut current = node.parent();
    while let Some(n) = current {
        if n.kind() == kind {
            return true;
        }
        current = n.parent();
    }
    false
}

fn expression(lw: &mut Lowerer, node: Node) -> Option<Expr> {
    let at = span(node);
    let kind = match node.kind() {
        "delete_expression" => {
            let args = named(node).into_iter().map(|n| Arg { name: None, value: lw.expr(n) }).collect();
            return Some(lw.call_named("delete", args, node));
        }
        "sizeof_expression" | "alignof_expression" | "offsetof_expression" => {
            ExprKind::Literal(Literal::Other(lw.text(node).into()))
        }
        "lambda_expression" => {
            let declarator = node.child_by_field_name("declarator");
            let params = declarator.and_then(|d| d.child_by_field_name("parameters")).map(named).unwrap_or_default();
            return Some(lw.lambda(node, params, node.child_by_field_name("body")));
        }
        "qualified_identifier" if node.child_by_field_name("scope").is_none() => {
            return node.child_by_field_name("name").map(|n| lw.expr(n));
        }
        "template_type" => return node.child_by_field_name("name").map(|n| lw.expr(n)),
        "concatenated_string" => {
            // Macros between string literals are operands.
            let parts = lw.exprs(named(node));
            let text: String = parts.iter().filter_map(|p| p.as_str()).collect();
            if parts.iter().all(|p| p.as_str().is_some()) {
                ExprKind::Literal(Literal::Str(text.into()))
            } else {
                ExprKind::Template(parts)
            }
        }
        _ => return None,
    };
    Some(Expr::new(kind, at))
}

fn function(lw: &mut Lowerer, node: Node, _out: &mut Vec<Stmt>) {
    let Some(declarator) = node.child_by_field_name("declarator") else { return };
    let Some(signature) = function_declarator(declarator) else { return };
    let Some(name_node) = signature.child_by_field_name("declarator").and_then(declarator_name) else { return };

    // `T C::method() { }` defined outside of its class
    let mut owner = None;
    let mut short = name_node;
    while short.kind() == "qualified_identifier" {
        owner = short.child_by_field_name("scope").map(|s| base_type_name(lw.text(s)).into());
        let Some(inner) = short.child_by_field_name("name") else { break };
        short = inner;
    }
    let name = lw.name(short);
    let known_owner: Option<TypeId> =
        owner.as_ref().and_then(|o: &Name| lw.module.types.iter().position(|t| t.name == *o).map(|i| i as TypeId));
    let owner_id = match (known_owner, owner) {
        (Some(id), _) => Some(id),
        // The class lives in a header. Record a partial declaration; the project index merges
        // declarations of the same type.
        (None, Some(owner)) if owner.starts_with(|c: char| c.is_uppercase()) => {
            let id = lw.begin_type(owner, TypeKind::Class, name_node, Some(name_node));
            lw.end_type();
            Some(id)
        }
        _ => None,
    };
    if let Some(id) = owner_id {
        lw.types.push(id);
    }
    let kind = match lw.types.last() {
        Some(id) if lw.module.types[*id as usize].name == name => FunctionKind::Constructor,
        Some(_) => FunctionKind::Method,
        None => FunctionKind::Function,
    };
    let f = lw.begin_function(name, kind, node, Some(short));
    let params = signature.child_by_field_name("parameters").map(named).unwrap_or_default();
    let params = params.into_iter().flat_map(|p| lw.param(p)).collect();
    let return_type = node.child_by_field_name("type").map(|t| declared_type(lw, &lw.type_text(t), declarator));
    let mut mods = modifiers(lw, node);
    mods.is_override = named(signature).iter().any(|n| n.kind() == "virtual_specifier");
    if kind != FunctionKind::Function {
        // `static` on a member is not about linkage.
        mods.public = true;
    }
    let function = lw.function_mut(f);
    function.params = params;
    function.return_type = return_type;
    function.modifiers = mods;

    let mut body = Vec::new();
    // Constructor initialiser list: `: member(value)`
    for init in child_of_kind(node, &["field_initializer_list"]).map(named).unwrap_or_default() {
        let parts = named(init);
        if let [member, args] = parts.as_slice() {
            let mut args = lw.args(*args);
            let value = if args.len() == 1 {
                args.remove(0).value
            } else {
                Expr::new(ExprKind::Sequence(args.into_iter().map(|a| a.value).collect()), span(init))
            };
            let object = Box::new(Expr::new(ExprKind::This, span(*member)));
            let target = Expr::new(ExprKind::Member { object, property: lw.name(*member) }, span(*member));
            let assign = ExprKind::Assign { target: Box::new(target), op: None, value: Box::new(value) };
            lw.push(&mut body, StmtKind::Expr(Expr::new(assign, span(init))), init);
        }
    }
    let has_body = node.child_by_field_name("body").map(|b| body.extend(lw.block(b))).is_some();
    lw.end_function(f, has_body.then_some(body));
    if owner_id.is_some() {
        lw.types.pop();
    }
}

fn declaration(lw: &mut Lowerer, node: Node, out: &mut Vec<Stmt>) {
    let ty_node = node.child_by_field_name("type");
    if let Some(ty) = ty_node.filter(|t| t.kind().ends_with("_specifier")) {
        type_decl(lw, ty, None);
    }
    let base = ty_node.map(|t| lw.type_text(t)).unwrap_or_else(|| "".into());
    let is_static = modifiers(lw, node).is_static;
    for declarator in fields(node, "declarator") {
        if function_declarator(declarator).is_some() {
            continue; // prototype
        }
        let value = declarator.child_by_field_name("value");
        let inner = if declarator.kind() == "init_declarator" {
            declarator.child_by_field_name("declarator").unwrap_or(declarator)
        } else {
            declarator
        };
        let Some(name) = declarator_name(inner) else { continue };
        let ty = declared_type(lw, &base, inner);
        let init = value.map(|v| match v.kind() {
            // `Foo foo(1)` and `Foo foo{1}` construct a Foo
            "argument_list" | "initializer_list" if !base.is_empty() && !ty.contains(['[', '*']) => {
                Expr::new(ExprKind::New { ty: base.clone(), args: lw.args(v) }, span(v))
            }
            _ => lw.expr(v),
        });
        let destructure = name.kind() == "structured_binding_declarator";
        let mut bindings = if destructure { lw.pattern_bindings(name) } else { vec![lw.binding(name, None)] };
        for binding in &mut bindings {
            binding.ty = (!destructure).then(|| ty.clone());
        }
        lw.push_let(out, declarator, bindings, init, destructure);
        if is_static && let Some(Stmt { kind: StmtKind::Let { persistent, .. }, .. }) = out.last_mut() {
            *persistent = true;
        }
    }
}

fn type_decl(lw: &mut Lowerer, node: Node, typedef_name: Option<Node>) {
    let kind = match node.kind() {
        "struct_specifier" | "union_specifier" => TypeKind::Struct,
        "class_specifier" => TypeKind::Class,
        "enum_specifier" => TypeKind::Enum,
        _ => return,
    };
    let Some(body) = node.child_by_field_name("body") else { return };
    let name_node = node.child_by_field_name("name").or(typedef_name);
    let name = name_node.map_or_else(|| "<anonymous>".into(), |n| base_type_name(lw.text(n)).into());
    let id = lw.begin_type(name, kind, node, name_node);
    let bases = child_of_kind(node, &["base_class_clause"]).map(named).unwrap_or_default();
    let bases = bases.into_iter().filter(|b| b.kind() != "access_specifier");
    let supertypes = bases.map(|b| base_type_name(lw.text(b)).into()).collect();
    lw.type_mut(id).supertypes = supertypes;
    lw.type_mut(id).modifiers.public = true;

    let mut private = kind == TypeKind::Class;
    for member in named(body) {
        match member.kind() {
            "access_specifier" => private = lw.text(member).starts_with("private"),
            "field_declaration" => {
                let base = member.child_by_field_name("type").map(|t| lw.type_text(t)).unwrap_or_else(|| "".into());
                for declarator in fields(member, "declarator") {
                    if function_declarator(declarator).is_some() {
                        continue;
                    }
                    let Some(name) = declarator_name(declarator) else { continue };
                    let init = member.child_by_field_name("default_value").map(|v| lw.expr(v));
                    let field = Field {
                        name: lw.name(name),
                        ty: Some(declared_type(lw, &base, declarator)),
                        init,
                        annotations: Vec::new(),
                        modifiers: Modifiers { private, public: !private, ..Default::default() },
                        span: span(declarator),
                    };
                    lw.type_mut(id).fields.push(field);
                }
            }
            "function_definition" | "template_declaration" => {
                let first = lw.module.functions.len();
                let mut ignored = Vec::new();
                lw.stmt(member, &mut ignored);
                if private && let Some(f) = lw.module.functions.get_mut(first) {
                    (f.modifiers.private, f.modifiers.public) = (true, false);
                }
            }
            "class_specifier" | "struct_specifier" | "enum_specifier" => type_decl(lw, member, None),
            _ => {}
        }
    }
    lw.end_type();
}
