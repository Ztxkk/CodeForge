//! Queries over one resolved file.

use crate::normalize_path;
use codeforge_core::{Language, Name};
use codeforge_ir::*;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// What a call expression refers to, as far as a single file can tell.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Callee {
    /// A function of the same file.
    Local(FunctionId),
    /// An unqualified name declared elsewhere.
    Bare(Name),
    /// A function reached through an import.
    Imported {
        module: Name,
        name: Name,
    },
    /// A method on a value or class of a known type.
    Method {
        ty: Name,
        name: Name,
    },
    /// A method of the surrounding class.
    SelfMethod(Name),
    Constructor(Name),
    Unknown,
}

struct Definition<'m> {
    value: &'m Expr,
    destructured: bool,
}

pub struct Context<'m> {
    pub module: &'m Module,
    /// Assigned values per variable.
    definitions: Vec<Vec<Definition<'m>>>,
    /// Import variable to dotted path.
    imports: HashMap<&'m str, (Name, Option<Name>)>,
    /// Values assigned to `this.field` per type and field.
    field_values: HashMap<(TypeId, &'m str), Vec<&'m Expr>>,
    /// Name to lambda or named function visible in the whole file.
    functions: HashMap<&'m str, FunctionId>,
}

const MAX_DEPTH: u32 = 12;

impl<'m> Context<'m> {
    pub fn new(module: &'m Module) -> Self {
        let mut context = Context {
            module,
            definitions: module.variables.iter().map(|_| Vec::new()).collect(),
            imports: HashMap::new(),
            field_values: HashMap::new(),
            functions: HashMap::new(),
        };
        for import in &module.imports {
            let path: Name = normalize_path(import.module.trim_start_matches("node:")).into();
            if let Some(alias) = &import.alias {
                // `import a.b` binds `a`, not `a.b`.
                let binds_root = module.language == Language::Python && !path.is_empty() && path.starts_with(&**alias);
                let target = if binds_root { alias.clone() } else { path.clone() };
                context.imports.insert(alias, (target, None));
            }
            for name in &import.names {
                let member = (&*name.name != "default").then(|| name.name.clone());
                context.imports.insert(&name.local, (path.clone(), member));
            }
        }
        // Declarations first: in `o.f = () => f()` the lambda shares the name of the function it calls.
        for kind in [FunctionKind::Function, FunctionKind::Lambda] {
            for (id, function) in
                module.functions.iter().enumerate().filter(|(_, f)| f.kind == kind && &*f.name != "<lambda>")
            {
                let is_property =
                    kind == FunctionKind::Lambda && !module.variables.iter().any(|v| v.name == function.name);
                if !is_property {
                    context.functions.entry(&function.name).or_insert(id as FunctionId);
                }
            }
        }
        for (id, function) in module.functions.iter().enumerate() {
            if let Some(body) = &function.body {
                let owner = context.owner(id as FunctionId);
                context.collect(body, owner);
            }
        }
        for (id, ty) in module.types.iter().enumerate() {
            for field in &ty.fields {
                if let Some(init) = &field.init {
                    context.field_values.entry((id as TypeId, &field.name)).or_default().push(init);
                }
            }
        }
        context
    }

    fn collect(&mut self, body: &'m [Stmt], owner: Option<TypeId>) {
        let mut record = |binding: &'m Binding, value: &'m Expr, destructured: bool| {
            if let Some(var) = binding.var {
                self.definitions[var as usize].push(Definition { value, destructured });
            }
        };
        let mut lets = |stmt: &'m Stmt| match &stmt.kind {
            StmtKind::Let { bindings, init: Some(init), destructure, .. } => {
                bindings.iter().for_each(|b| record(b, init, *destructure || bindings.len() > 1));
            }
            StmtKind::Loop(l) => {
                if let Some(iterable) = &l.iterable {
                    l.bindings.iter().for_each(|b| record(b, iterable, true));
                }
            }
            _ => {}
        };
        visit::walk_stmts(body, &mut lets);
        visit::walk_body(body, &mut |e| {
            if let ExprKind::Block(inner) = &e.kind {
                visit::walk_stmts(inner, &mut lets)
            }
        });
        visit::walk_body(body, &mut |e| match &e.kind {
            ExprKind::Assign { target, value, op } => match &target.kind {
                ExprKind::Name(_, Some(var)) => {
                    let destructured = op.is_some();
                    self.definitions[*var as usize].push(Definition { value, destructured });
                }
                ExprKind::Sequence(items) => {
                    let parts = if let ExprKind::Sequence(values) = &value.kind { values.as_slice() } else { &[] };
                    for (i, item) in items.iter().enumerate() {
                        if let ExprKind::Name(_, Some(var)) = item.kind {
                            let (value, destructured) = match parts.get(i) {
                                Some(part) if parts.len() == items.len() => (part, false),
                                _ => (&**value, true),
                            };
                            self.definitions[var as usize].push(Definition { value, destructured });
                        }
                    }
                }
                ExprKind::Member { object, property } if self.is_self(object) => {
                    if let Some(owner) = owner {
                        self.field_values.entry((owner, property)).or_default().push(value);
                    }
                }
                _ => {}
            },
            ExprKind::Bind { bindings, value, destructure } => {
                for var in bindings.iter().filter_map(|b| b.var) {
                    self.definitions[var as usize].push(Definition { value, destructured: *destructure });
                }
            }
            _ => {}
        });
    }

    pub fn variable(&self, var: VarId) -> &'m Variable {
        &self.module.variables[var as usize]
    }

    /// Class that `this` refers to inside a function, looking through closures.
    pub fn owner(&self, function: FunctionId) -> Option<TypeId> {
        let mut current = Some(function);
        while let Some(id) = current {
            let f = &self.module.functions[id as usize];
            if f.owner.is_some() {
                return f.owner;
            }
            current = f.parent;
        }
        None
    }

    /// `this`, or a parameter such as Python's `self` and Go's receiver.
    pub fn is_self(&self, expr: &Expr) -> bool {
        match &expr.kind {
            ExprKind::This => true,
            ExprKind::Name(_, Some(var)) => self.variable(*var).kind == VariableKind::Receiver,
            ExprKind::Unary { op: UnaryOp::Deref, operand } => self.is_self(operand),
            _ => false,
        }
    }

    /// The only value ever assigned to a variable, if there is exactly one.
    pub fn single_definition(&self, var: VarId) -> Option<&'m Expr> {
        let variable = self.variable(var);
        match self.definitions[var as usize].as_slice() {
            [only] if !only.destructured && !variable.escapes && variable.kind != VariableKind::Param => {
                Some(only.value)
            }
            _ => None,
        }
    }

    fn field_definition(&self, owner: TypeId, field: &str) -> Option<&'m Expr> {
        match self.field_values.get(&(owner, field))?.as_slice() {
            [only] => Some(only),
            _ => None,
        }
    }

    pub fn field_type(&self, owner: TypeId, field: &str) -> Option<Name> {
        let mut current = Some(owner);
        while let Some(id) = current {
            let decl = &self.module.types[id as usize];
            if let Some(f) = decl.fields.iter().find(|f| &*f.name == field) {
                if let Some(ty) = &f.ty {
                    return Some(ty.clone());
                }
                break;
            }
            current = decl.outer;
        }
        self.field_definition(owner, field).and_then(crate::resolve::constructed_type)
    }

    /// Constant value of an expression, following variables and fields that are assigned once
    /// and folding concatenations.
    pub fn constant(&self, expr: &Expr, function: FunctionId) -> Option<Literal> {
        self.constant_at(expr, function, 0)
    }

    fn constant_at(&self, expr: &Expr, function: FunctionId, depth: u32) -> Option<Literal> {
        if depth > MAX_DEPTH {
            return None;
        }
        let next = |e: &Expr| self.constant_at(e, function, depth + 1);
        match &expr.kind {
            ExprKind::Literal(l) => Some(l.clone()),
            ExprKind::Name(_, Some(var)) => next(self.single_definition(*var)?),
            ExprKind::Member { object, property } if self.is_self(object) => {
                next(self.field_definition(self.owner(function)?, property)?)
            }
            // `Constants.KEY` within the file
            ExprKind::Member { object, property } => {
                let name = object.as_name()?;
                let ty = self.module.types.iter().position(|t| t.name == *name)?;
                next(self.field_definition(ty as TypeId, property)?)
            }
            ExprKind::Cast { value, .. } => next(value),
            ExprKind::Binary { op: BinaryOp::Add | BinaryOp::Concat, left, right } => match (next(left)?, next(right)?)
            {
                (Literal::Str(a), Literal::Str(b)) => Some(Literal::Str(format!("{a}{b}").into())),
                _ => None,
            },
            ExprKind::Template(parts) => {
                let mut text = String::new();
                for part in parts {
                    match next(part)? {
                        Literal::Str(s) | Literal::Num(s) => text.push_str(&s),
                        _ => return None,
                    }
                }
                Some(Literal::Str(text.into()))
            }
            _ => None,
        }
    }

    /// Full dotted path of a value: imports are expanded, and variables are replaced by their
    /// type or by the call that produced them.
    ///
    /// `st.executeQuery` becomes `java.sql.Statement.executeQuery`, and `cur.execute` becomes
    /// `sqlite3.connect().cursor().execute`.
    pub fn canonical(&self, expr: &Expr, function: FunctionId) -> Option<String> {
        self.canonical_at(expr, function, 0)
    }

    fn canonical_at(&self, expr: &Expr, function: FunctionId, depth: u32) -> Option<String> {
        if depth > MAX_DEPTH {
            return None;
        }
        let next = |e: &Expr| self.canonical_at(e, function, depth + 1);
        Some(match &expr.kind {
            ExprKind::Name(name, None) => self.type_path(name),
            ExprKind::Name(name, Some(var)) => {
                let variable = self.variable(*var);
                if variable.kind == VariableKind::Import {
                    return Some(self.import_path(name));
                }
                if let Some(ty) = &variable.ty {
                    return Some(self.type_path(ty));
                }
                match self.definitions[*var as usize].as_slice() {
                    [only] if variable.kind != VariableKind::Param => {
                        let base = match &only.value.kind {
                            ExprKind::Call { .. }
                            | ExprKind::New { .. }
                            | ExprKind::Member { .. }
                            | ExprKind::Name(..) => next(only.value)?,
                            _ => return Some(name.to_string()),
                        };
                        // `const { exec } = childProcess`
                        if only.destructured && self.module.language != Language::Go {
                            format!("{base}.{name}")
                        } else {
                            base
                        }
                    }
                    _ => name.to_string(),
                }
            }
            ExprKind::This => "this".into(),
            ExprKind::Member { object, property } => {
                if self.is_self(object)
                    && let Some(owner) = self.owner(function)
                {
                    if let Some(ty) = self.field_type(owner, property) {
                        return Some(self.type_path(&ty));
                    }
                    let value = self.field_definition(owner, property);
                    if let Some(value) = value.filter(|v| matches!(v.kind, ExprKind::Call { .. })) {
                        return next(value);
                    }
                    return Some(format!("this.{property}"));
                }
                format!("{}.{property}", next(object).unwrap_or_else(|| "?".into()))
            }
            ExprKind::Call { callee, .. } => format!("{}()", self.callee_path_at(callee, function, depth + 1)?),
            ExprKind::New { ty, .. } => self.type_path(ty),
            ExprKind::Index { object, .. } => format!("{}[]", next(object)?),
            ExprKind::Cast { ty, .. } => self.type_path(ty),
            ExprKind::Unary { op: UnaryOp::Deref | UnaryOp::AddressOf, operand } => next(operand)?,
            _ => return None,
        })
    }

    /// Canonical path of a callee. Unlike a plain value, `this.field.method` keeps the method name.
    pub fn callee_path(&self, callee: &Expr, function: FunctionId) -> Option<String> {
        self.callee_path_at(callee, function, 0)
    }

    fn callee_path_at(&self, callee: &Expr, function: FunctionId, depth: u32) -> Option<String> {
        match &callee.kind {
            ExprKind::Member { object, property } => {
                let object = self.canonical_at(object, function, depth + 1).unwrap_or_else(|| "?".into());
                Some(format!("{object}.{property}"))
            }
            ExprKind::Name(name, Some(var)) if self.variable(*var).ty.is_some() => Some(name.to_string()),
            _ => self.canonical_at(callee, function, depth + 1),
        }
    }

    fn import_path(&self, local: &str) -> String {
        match self.imports.get(local) {
            Some((module, Some(name))) if module.is_empty() => name.to_string(),
            Some((module, Some(name))) => format!("{module}.{name}"),
            Some((module, None)) => module.to_string(),
            None => local.to_string(),
        }
    }

    /// Expands the first segment of a type or function name through the imports.
    pub fn type_path(&self, name: &str) -> String {
        let bare = name.trim_start_matches(['&', '*', '\\']);
        let end = bare.find(['<', '[', '(', '?', '*', '&', ' ']).unwrap_or(bare.len());
        let path = normalize_path(&bare[..end]);
        let (first, rest) = path.split_once('.').map_or((path.as_str(), None), |(a, b)| (a, Some(b)));
        if !self.imports.contains_key(first) {
            return path;
        }
        let base = self.import_path(first);
        rest.map_or(base.clone(), |rest| format!("{base}.{rest}"))
    }

    /// Function of this file with the given unqualified name.
    pub fn local_function(&self, name: &str) -> Option<FunctionId> {
        self.functions.get(name).copied()
    }

    /// Classifies the target of a call for cross-file resolution.
    pub fn callee(&self, callee: &Expr, function: FunctionId) -> Callee {
        let is_type_name = |n: &str| n.starts_with(|c: char| c.is_uppercase());
        match &callee.kind {
            ExprKind::Lambda(id) => Callee::Local(*id),
            ExprKind::Name(name, None) => match self.local_function(name) {
                Some(id) => Callee::Local(id),
                None => {
                    let owner = self.owner(function);
                    let implicit_this = matches!(
                        self.module.language,
                        Language::Java | Language::Kotlin | Language::CSharp | Language::Cpp
                    );
                    let is_method = owner.is_some_and(|t| {
                        let methods = &self.module.types[t as usize].methods;
                        methods.iter().any(|m| self.module.functions[*m as usize].name == *name)
                    });
                    if implicit_this && (is_method || (owner.is_some() && !is_type_name(name))) {
                        Callee::SelfMethod(name.clone())
                    } else {
                        Callee::Bare(name.clone())
                    }
                }
            },
            ExprKind::Name(name, Some(var)) => {
                if self.variable(*var).kind == VariableKind::Import {
                    return match self.imports.get(&**name) {
                        Some((module, Some(member))) => {
                            Callee::Imported { module: module.clone(), name: member.clone() }
                        }
                        Some((module, None)) => Callee::Imported { module: module.clone(), name: "default".into() },
                        None => Callee::Unknown,
                    };
                }
                match self.single_definition(*var).map(|e| &e.kind) {
                    Some(ExprKind::Lambda(id)) => Callee::Local(*id),
                    Some(ExprKind::Name(target, None)) => {
                        self.local_function(target).map_or_else(|| Callee::Bare(target.clone()), Callee::Local)
                    }
                    _ => Callee::Unknown,
                }
            }
            ExprKind::Member { object, property } => {
                if self.is_self(object) {
                    return Callee::SelfMethod(property.clone());
                }
                let method = |ty: &str| Callee::Method { ty: base_type_name(ty).into(), name: property.clone() };
                match &object.kind {
                    ExprKind::Name(name, _) if &**name == "super" => Callee::SelfMethod(property.clone()),
                    // Rust `Self::f()`, PHP `self::f()` and `static::f()`
                    ExprKind::Name(name, None) if matches!(&**name, "Self" | "self" | "static" | "parent") => {
                        Callee::SelfMethod(property.clone())
                    }
                    ExprKind::Name(name, None) if self.module.language == Language::Rust && !is_type_name(name) => {
                        Callee::Imported { module: name.clone(), name: property.clone() }
                    }
                    ExprKind::Name(name, None) => method(name),
                    ExprKind::Name(name, Some(var)) => {
                        let variable = self.variable(*var);
                        if variable.kind == VariableKind::Import {
                            return match self.imports.get(&**name) {
                                // The import is a class or an object: `Foo.bar()`
                                Some((_, Some(member))) if is_type_name(member) => method(member),
                                Some((module, Some(member))) => {
                                    let separator = if module.is_empty() || module.ends_with('.') { "" } else { "." };
                                    Callee::Imported {
                                        module: format!("{module}{separator}{member}").into(),
                                        name: property.clone(),
                                    }
                                }
                                Some((module, None)) => {
                                    Callee::Imported { module: module.clone(), name: property.clone() }
                                }
                                None => Callee::Unknown,
                            };
                        }
                        let inferred = || self.single_definition(*var).and_then(crate::resolve::constructed_type);
                        variable.ty.clone().or_else(inferred).map_or(Callee::Unknown, |ty| method(&ty))
                    }
                    ExprKind::Member { object: inner, property: field } if self.is_self(inner) => {
                        let ty = self.owner(function).and_then(|o| self.field_type(o, field));
                        ty.map_or(Callee::Unknown, |ty| method(&ty))
                    }
                    ExprKind::New { ty, .. } => method(ty),
                    // Rust `crate::db::query()`, C++ `ns::Class::f()`, Python `pkg.mod.f()`
                    ExprKind::Member { property: last, .. } => {
                        if is_type_name(last) {
                            method(last)
                        } else {
                            let module = self.canonical(object, function).unwrap_or_default();
                            Callee::Imported { module: module.into(), name: property.clone() }
                        }
                    }
                    _ => Callee::Unknown,
                }
            }
            _ => Callee::Unknown,
        }
    }
}
