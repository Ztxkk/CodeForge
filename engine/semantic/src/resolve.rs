//! Scope analysis: declares variables and links names to them.

use codeforge_core::{Language, Name, Span};
use codeforge_ir::*;
use std::collections::{HashMap, HashSet};

#[derive(Default)]
struct Scope {
    names: HashMap<Name, VarId>,
    /// Boundary between functions.
    is_function: bool,
    function: FunctionId,
    /// Nested functions. Their bodies are resolved when the scope closes, because they may
    /// use variables that are declared after them.
    pending: Vec<FunctionId>,
    /// `global`/`nonlocal` names of this function.
    outer_names: HashSet<Name>,
}

struct Resolver<'m> {
    module: &'m mut Module,
    scopes: Vec<Scope>,
    done: Vec<bool>,
    lang: Language,
}

/// Fills in [`Module::variables`], every [`Binding::var`] and the variable of every
/// [`ExprKind::Name`]. Names that stay unresolved refer to functions, types or globals of
/// other files. In languages with an implicit `this`, bare field names become member accesses.
pub fn resolve(module: &mut Module) {
    if module.functions.is_empty() {
        return;
    }
    let count = module.functions.len();
    let lang = module.language;
    let mut r = Resolver { module, scopes: Vec::new(), done: vec![false; count], lang };
    r.function(0);
    // Methods and other functions that no statement mentions.
    for id in 0..count as FunctionId {
        r.function(id);
    }
}

impl Resolver<'_> {
    fn function(&mut self, id: FunctionId) {
        if std::mem::replace(&mut self.done[id as usize], true) {
            return;
        }
        self.scopes.push(Scope { is_function: true, function: id, ..Default::default() });
        if id == 0 {
            self.declare_imports();
        }
        let mut params = std::mem::take(&mut self.module.functions[id as usize].params);
        for param in &mut params {
            if let Some(default) = &mut param.default {
                self.expr(default);
            }
            let kind = if param.receiver { VariableKind::Receiver } else { VariableKind::Param };
            let destructured = param.bindings.len() > 1;
            for binding in &mut param.bindings {
                self.declare(binding, kind, destructured);
            }
        }
        self.module.functions[id as usize].params = params;

        if let Some(mut body) = self.module.functions[id as usize].body.take() {
            self.hoist(&body);
            self.stmts(&mut body);
            self.module.functions[id as usize].body = Some(body);
        }
        if id == 0 {
            self.fields();
            // Methods see the module scope, or the scope of the function that defines the class.
            let top_level = (1..self.module.functions.len() as FunctionId)
                .filter(|f| self.module.functions[*f as usize].parent == Some(0));
            let top_level: Vec<_> = top_level.collect();
            self.scopes[0].pending.extend(top_level);
        } else {
            let nested = (id + 1..self.module.functions.len() as FunctionId)
                .filter(|f| self.module.functions[*f as usize].parent == Some(id));
            let nested: Vec<_> = nested.collect();
            self.scopes.last_mut().unwrap().pending.extend(nested);
        }
        self.pop();
    }

    fn declare_imports(&mut self) {
        let mut found: Vec<(Name, Span)> = Vec::new();
        for import in &self.module.imports {
            found.extend(import.alias.iter().map(|a| (a.clone(), import.span)));
            let names = import.names.iter().filter(|n| !n.local.is_empty());
            found.extend(names.map(|n| (n.local.clone(), n.span)));
        }
        for (name, span) in found {
            let mut binding = Binding { name, ty: None, var: None, span };
            self.declare(&mut binding, VariableKind::Import, false);
        }
    }

    fn fields(&mut self) {
        for t in 0..self.module.types.len() {
            let mut fields = std::mem::take(&mut self.module.types[t].fields);
            for init in fields.iter_mut().filter_map(|f| f.init.as_mut()) {
                self.expr(init);
            }
            self.module.types[t].fields = fields;
        }
    }

    // ---- scopes -------------------------------------------------------------------------

    fn push(&mut self) {
        let function = self.current();
        self.scopes.push(Scope { function, ..Default::default() });
    }

    fn pop(&mut self) {
        let pending = std::mem::take(&mut self.scopes.last_mut().unwrap().pending);
        for id in pending {
            self.function(id);
        }
        self.scopes.pop();
    }

    fn current(&self) -> FunctionId {
        self.scopes.last().map_or(0, |s| s.function)
    }

    fn function_scope(&mut self) -> &mut Scope {
        self.scopes.iter_mut().rev().find(|s| s.is_function).unwrap()
    }

    /// Languages where assigning an unknown name declares a function-level variable.
    fn assignment_declares(&self) -> bool {
        matches!(self.lang, Language::Python | Language::Php)
    }

    fn lookup(&self, name: &str) -> Option<VarId> {
        let mut skip_function = None;
        for scope in self.scopes.iter().rev() {
            if skip_function == Some(scope.function) {
                continue;
            }
            if let Some(var) = scope.names.get(name) {
                return Some(*var);
            }
            if scope.is_function {
                if scope.outer_names.contains(name) {
                    skip_function = Some(scope.function);
                }
                // PHP functions do not see outer variables. Closures list them in `use`,
                // arrow functions capture everything; both are lambdas here.
                let function = &self.module.functions[scope.function as usize];
                if self.lang == Language::Php
                    && function.kind != FunctionKind::Lambda
                    && !scope.outer_names.contains(name)
                {
                    return None;
                }
            }
        }
        None
    }

    fn new_variable(
        &mut self,
        name: Name,
        kind: VariableKind,
        ty: Option<Name>,
        span: Span,
        destructured: bool,
    ) -> VarId {
        let id = self.module.variables.len() as VarId;
        let function = self.current();
        let kind = if function == 0 && kind == VariableKind::Local { VariableKind::Global } else { kind };
        self.module.variables.push(Variable {
            name,
            kind,
            function,
            ty,
            span,
            reads: 0,
            writes: 0,
            captured: false,
            escapes: false,
            destructured,
        });
        id
    }

    fn declare(&mut self, binding: &mut Binding, kind: VariableKind, destructured: bool) {
        let var = self.new_variable(binding.name.clone(), kind, binding.ty.clone(), binding.span, destructured);
        self.scopes.last_mut().unwrap().names.insert(binding.name.clone(), var);
        binding.var = Some(var);
    }

    /// Declares in the function scope, reusing an existing variable of that name.
    fn declare_hoisted(&mut self, name: &Name, span: Span, ty: Option<&Name>) -> VarId {
        if let Some(var) = self.function_scope().names.get(name) {
            return *var;
        }
        let var = self.new_variable(name.clone(), VariableKind::Local, ty.cloned(), span, false);
        self.function_scope().names.insert(name.clone(), var);
        var
    }

    /// Declares function-scoped variables before the body is walked.
    fn hoist(&mut self, body: &[Stmt]) {
        let mut found: Vec<(Name, Span, Option<Name>)> = Vec::new();
        let mut outer = Vec::new();
        let assigning = self.assignment_declares();
        visit::walk_stmts(body, &mut |stmt| match &stmt.kind {
            StmtKind::OuterNames(names) => outer.extend(names.iter().cloned()),
            StmtKind::Let { bindings, hoisted: true, .. } => {
                found.extend(bindings.iter().map(|b| (b.name.clone(), b.span, b.ty.clone())));
            }
            StmtKind::Loop(l) if assigning => {
                found.extend(l.bindings.iter().map(|b| (b.name.clone(), b.span, None)));
            }
            _ => {}
        });
        if assigning {
            visit::walk_body(body, &mut |e| {
                if let ExprKind::Assign { target, .. } = &e.kind {
                    let mut targets = vec![&**target];
                    while let Some(t) = targets.pop() {
                        match &t.kind {
                            ExprKind::Name(name, _) => found.push((name.clone(), t.span, None)),
                            ExprKind::Sequence(items) | ExprKind::Other(items) => targets.extend(items),
                            _ => {}
                        }
                    }
                }
            });
        }
        self.function_scope().outer_names.extend(outer.iter().cloned());
        found.sort_by_key(|(_, span, _)| *span);
        for (name, span, ty) in found {
            if !outer.contains(&name) {
                self.declare_hoisted(&name, span, ty.as_ref());
            }
        }
    }

    // ---- statements ---------------------------------------------------------------------

    fn block(&mut self, body: &mut [Stmt]) {
        self.push();
        self.stmts(body);
        self.pop();
    }

    fn stmts(&mut self, body: &mut [Stmt]) {
        body.iter_mut().for_each(|s| self.stmt(s));
    }

    fn stmt(&mut self, stmt: &mut Stmt) {
        match &mut stmt.kind {
            StmtKind::Expr(e) => self.statement_expr(e),
            StmtKind::Let { bindings, init, destructure, hoisted, persistent, .. } => {
                if let Some(init) = init {
                    self.expr(init);
                }
                let many = *destructure || bindings.len() > 1;
                for binding in bindings.iter_mut() {
                    let in_scope = self.scopes.last().and_then(|s| s.names.get(&binding.name)).copied();
                    if *hoisted {
                        let var = self.declare_hoisted(&binding.name, binding.span, binding.ty.as_ref());
                        // The first declaration defines the variable, later ones assign it.
                        if self.module.variables[var as usize].span != binding.span {
                            self.module.variables[var as usize].writes += 1;
                        }
                        self.module.variables[var as usize].destructured |= many;
                        binding.var = Some(var);
                    } else if let (Language::Go, true, Some(var)) = (self.lang, many, in_scope) {
                        // `a, err := f()` assigns an `err` that already exists in this scope.
                        self.module.variables[var as usize].writes += 1;
                        binding.var = Some(var);
                    } else {
                        self.declare(binding, VariableKind::Local, many);
                    }
                    if *persistent && let Some(var) = binding.var {
                        self.module.variables[var as usize].escapes = true;
                    }
                    if let (Some(var), false, Some(init)) = (binding.var, many, &init) {
                        self.infer_type(var, init);
                    }
                }
            }
            StmtKind::If { cond, then, otherwise } => {
                // Pattern variables of Java and C# stay in scope after the `if`.
                let leaks = matches!(self.lang, Language::Java | Language::CSharp);
                if !leaks {
                    self.push();
                }
                self.expr(cond);
                self.block(then);
                if let Some(otherwise) = otherwise {
                    self.block(otherwise);
                }
                if !leaks {
                    self.pop();
                }
            }
            StmtKind::Loop(l) => {
                self.push();
                if let Some(iterable) = &mut l.iterable {
                    self.expr(iterable);
                }
                self.stmts(&mut l.init);
                if l.reuses_bindings || self.assignment_declares() {
                    for binding in &mut l.bindings {
                        let var = match self.lookup(&binding.name) {
                            Some(var) => var,
                            None if self.assignment_declares() => {
                                self.declare_hoisted(&binding.name, binding.span, None)
                            }
                            None => continue,
                        };
                        let variable = &mut self.module.variables[var as usize];
                        if variable.span == binding.span {
                            variable.kind = VariableKind::Loop;
                        } else {
                            variable.writes += 1;
                        }
                        binding.var = Some(var);
                    }
                } else {
                    let many = l.bindings.len() > 1;
                    l.bindings.iter_mut().for_each(|b| self.declare(b, VariableKind::Loop, many));
                }
                if let Some(cond) = &mut l.cond {
                    self.expr(cond);
                }
                l.update.iter_mut().for_each(|u| self.statement_expr(u));
                self.block(&mut l.body);
                self.block(&mut l.otherwise);
                self.pop();
            }
            StmtKind::Switch { subject, cases } => {
                if let Some(subject) = subject {
                    self.expr(subject);
                }
                // C-like languages share one scope between the cases.
                self.push();
                for case in cases {
                    self.push();
                    case.bindings.iter_mut().for_each(|b| self.declare(b, VariableKind::Local, true));
                    case.labels.iter_mut().for_each(|l| self.expr(l));
                    if let Some(guard) = &mut case.guard {
                        self.expr(guard);
                    }
                    self.stmts(&mut case.body);
                    self.pop();
                }
                self.pop();
            }
            StmtKind::Try(t) => {
                self.push();
                self.stmts(&mut t.resources);
                self.block(&mut t.body);
                self.pop();
                for catch in &mut t.catches {
                    self.push();
                    if let Some(binding) = &mut catch.binding {
                        self.declare(binding, VariableKind::Catch, false);
                    }
                    self.stmts(&mut catch.body);
                    self.pop();
                }
                self.block(&mut t.otherwise);
                if let Some(finally) = &mut t.finally {
                    self.block(finally);
                }
            }
            StmtKind::Block(body) => self.block(body),
            StmtKind::Labeled(_, inner) => self.stmt(inner),
            StmtKind::Return(Some(e)) | StmtKind::Throw(Some(e)) | StmtKind::Defer(e) => self.expr(e),
            StmtKind::LocalFunction(id) => self.scopes.last_mut().unwrap().pending.push(*id),
            _ => {}
        }
    }

    /// An expression whose value is discarded: `x += 1` alone does not count as reading `x`.
    fn statement_expr(&mut self, expr: &mut Expr) {
        match &mut expr.kind {
            ExprKind::Unary { op: UnaryOp::Step, operand } if matches!(operand.kind, ExprKind::Name(..)) => {
                self.write(operand);
            }
            ExprKind::Assign { target, value, .. } if matches!(target.kind, ExprKind::Name(..)) => {
                self.expr(value);
                self.write(target);
                if let ExprKind::Name(_, Some(var)) = target.kind {
                    self.infer_type(var, value);
                }
            }
            _ => self.expr(expr),
        }
    }

    // ---- expressions --------------------------------------------------------------------

    fn write(&mut self, target: &mut Expr) {
        match &mut target.kind {
            ExprKind::Name(name, slot) => {
                let Some(var) = self.lookup(name) else {
                    self.implicit_field(target);
                    return;
                };
                *slot = Some(var);
                let current = self.current();
                let variable = &mut self.module.variables[var as usize];
                // A hoisted variable is declared by its first assignment.
                if variable.span != target.span {
                    variable.writes += 1;
                }
                variable.captured |= variable.function != current;
            }
            ExprKind::Sequence(items) | ExprKind::Other(items) => {
                for item in items {
                    if let ExprKind::Name(name, _) = &item.kind
                        && let Some(var) = self.lookup(name)
                    {
                        self.module.variables[var as usize].destructured = true;
                    }
                    self.write(item);
                }
            }
            // `{ a, b } = value`
            ExprKind::Map(entries) => entries.iter_mut().for_each(|(_, v)| self.write(v)),
            _ => self.expr(target),
        }
    }

    fn read(&mut self, expr: &mut Expr) {
        let ExprKind::Name(name, slot) = &mut expr.kind else { return };
        let Some(var) = self.lookup(name) else {
            self.implicit_field(expr);
            return;
        };
        *slot = Some(var);
        let current = self.current();
        let variable = &mut self.module.variables[var as usize];
        variable.reads += 1;
        variable.captured |= variable.function != current;
    }

    /// `name` inside a method means `this.name` if the class declares such a field.
    fn implicit_field(&mut self, expr: &mut Expr) {
        if !matches!(self.lang, Language::Java | Language::Kotlin | Language::CSharp | Language::Cpp) {
            return;
        }
        let ExprKind::Name(name, _) = &expr.kind else { return };
        let mut function = Some(self.current());
        while let Some(id) = function {
            let f = &self.module.functions[id as usize];
            let mut ty = f.owner;
            while let Some(t) = ty {
                let decl = &self.module.types[t as usize];
                if decl.fields.iter().any(|field| field.name == *name) {
                    let object = Box::new(Expr::new(ExprKind::This, expr.span));
                    expr.kind = ExprKind::Member { object, property: name.clone() };
                    return;
                }
                ty = decl.outer;
            }
            function = f.parent;
        }
    }

    fn expr(&mut self, expr: &mut Expr) {
        match &mut expr.kind {
            ExprKind::Name(..) => self.read(expr),
            ExprKind::This | ExprKind::Literal(_) => {}
            ExprKind::Lambda(id) => {
                let id = *id;
                self.scopes.last_mut().unwrap().pending.push(id);
            }
            ExprKind::Template(items) | ExprKind::Sequence(items) | ExprKind::Other(items) => {
                items.iter_mut().for_each(|e| self.expr(e));
            }
            ExprKind::Call { callee, args } => {
                // A bare callee is a function name, never an implicit field.
                match &callee.kind {
                    ExprKind::Name(name, _) => {
                        if self.lookup(name).is_some() {
                            self.read(callee);
                        }
                    }
                    _ => self.expr(callee),
                }
                for arg in args {
                    self.expr(&mut arg.value);
                    // C++ may bind the argument to a non-const reference.
                    if let (Language::Cpp, ExprKind::Name(_, Some(var))) = (self.lang, &arg.value.kind) {
                        self.module.variables[*var as usize].escapes = true;
                    }
                }
            }
            ExprKind::New { args, .. } => args.iter_mut().for_each(|a| self.expr(&mut a.value)),
            ExprKind::Member { object, .. } => self.expr(object),
            ExprKind::Index { object, index } => {
                self.expr(object);
                self.expr(index);
            }
            ExprKind::Binary { left, right, .. } => {
                self.expr(left);
                self.expr(right);
            }
            ExprKind::Unary { op, operand } => {
                self.expr(operand);
                if let ExprKind::Name(_, Some(var)) = operand.kind {
                    let variable = &mut self.module.variables[var as usize];
                    match op {
                        UnaryOp::AddressOf => variable.escapes = true,
                        UnaryOp::Step => variable.writes += 1,
                        _ => {}
                    }
                }
            }
            ExprKind::Assign { target, op, value } => {
                self.expr(value);
                self.write(target);
                if op.is_none()
                    && let ExprKind::Name(_, Some(var)) = target.kind
                {
                    self.infer_type(var, value);
                    // The assignment itself yields a value, which counts as a use.
                    self.module.variables[var as usize].reads += 1;
                }
            }
            ExprKind::Bind { bindings, value, destructure } => {
                self.expr(value);
                let many = *destructure;
                bindings.iter_mut().for_each(|b| self.declare(b, VariableKind::Local, many));
            }
            ExprKind::Conditional { cond, then, otherwise } => {
                self.expr(cond);
                self.expr(then);
                self.expr(otherwise);
            }
            ExprKind::Map(entries) => {
                for (key, value) in entries {
                    self.expr(key);
                    self.expr(value);
                }
            }
            ExprKind::Cast { value, .. } => self.expr(value),
            ExprKind::Block(body) => self.block(body),
            ExprKind::Comprehension { clauses, conditions, element } => {
                self.push();
                for (bindings, iterable) in clauses {
                    self.expr(iterable);
                    let many = bindings.len() > 1;
                    bindings.iter_mut().for_each(|b| self.declare(b, VariableKind::Loop, many));
                }
                conditions.iter_mut().for_each(|c| self.expr(c));
                self.expr(element);
                self.pop();
            }
        }
    }

    /// Records the type of a variable that is initialised by a constructor.
    fn infer_type(&mut self, var: VarId, init: &Expr) {
        let variable = &mut self.module.variables[var as usize];
        if variable.ty.is_none() {
            variable.ty = constructed_type(init);
        }
    }
}

/// Type of `new T()`, `(T) x`, `T()` with a capitalised name, and Rust's `T::new()`.
pub(crate) fn constructed_type(expr: &Expr) -> Option<Name> {
    let is_type = |n: &str| n.starts_with(|c: char| c.is_ascii_uppercase());
    match &expr.kind {
        ExprKind::New { ty, .. } if &**ty != "?" => Some(ty.clone()),
        ExprKind::Cast { ty, .. } if &**ty != "?" => Some(ty.clone()),
        ExprKind::Unary { op: UnaryOp::AddressOf, operand } => constructed_type(operand),
        ExprKind::Call { callee, .. } => match &callee.kind {
            ExprKind::Name(name, _) if is_type(name) => Some(name.clone()),
            ExprKind::Member { object, property } if &**property == "new" => {
                let path = object.path()?;
                is_type(base_type_name(&path)).then(|| path.into())
            }
            _ => None,
        },
        _ => None,
    }
}
