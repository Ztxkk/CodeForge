//! Generic traversal helpers.

use crate::*;

/// Calls `f` for each direct child expression. Nested statements inside
/// [`ExprKind::Block`] are visited through [`stmt_exprs`]; lambda bodies are not entered,
/// because they are separate functions.
pub fn children<'a>(expr: &'a Expr, f: &mut dyn FnMut(&'a Expr)) {
    use ExprKind::*;
    match &expr.kind {
        Name(..) | This | Literal(_) | Lambda(_) => {}
        Template(items) | Sequence(items) | Other(items) => items.iter().for_each(f),
        Call { callee, args } => {
            f(callee);
            args.iter().for_each(|a| f(&a.value));
        }
        New { args, .. } => args.iter().for_each(|a| f(&a.value)),
        Member { object, .. } => f(object),
        Index { object, index } => {
            f(object);
            f(index);
        }
        Binary { left, right, .. } => {
            f(left);
            f(right);
        }
        Unary { operand, .. } => f(operand),
        // The value is evaluated before the target is written.
        Assign { target, value, .. } => {
            f(value);
            f(target);
        }
        Bind { value, .. } | Cast { value, .. } => f(value),
        Conditional { cond, then, otherwise } => {
            f(cond);
            f(then);
            f(otherwise);
        }
        Map(entries) => entries.iter().for_each(|(k, v)| {
            f(k);
            f(v);
        }),
        Block(stmts) => stmts.iter().for_each(|s| stmt_exprs(s, f)),
        Comprehension { clauses, conditions, element } => {
            clauses.iter().for_each(|(_, e)| f(e));
            conditions.iter().for_each(&mut *f);
            f(element);
        }
    }
}

/// Pre-order walk over `expr` and all nested expressions.
pub fn walk_expr<'a>(expr: &'a Expr, f: &mut dyn FnMut(&'a Expr)) {
    f(expr);
    children(expr, &mut |child| walk_expr(child, f));
}

/// Calls `f` for each expression directly owned by the statement or by its nested statements.
pub fn stmt_exprs<'a>(stmt: &'a Stmt, f: &mut dyn FnMut(&'a Expr)) {
    own_exprs(stmt, f);
    for body in bodies(stmt) {
        body.iter().for_each(|s| stmt_exprs(s, f));
    }
}

/// Expressions of the statement itself, without those of nested statements.
pub fn own_exprs<'a>(stmt: &'a Stmt, f: &mut dyn FnMut(&'a Expr)) {
    use StmtKind::*;
    match &stmt.kind {
        Expr(e) | Defer(e) | Return(Some(e)) | Throw(Some(e)) => f(e),
        Let { init: Some(e), .. } => f(e),
        If { cond, .. } => f(cond),
        Loop(l) => {
            l.iterable.iter().for_each(&mut *f);
            l.cond.iter().for_each(&mut *f);
            l.update.iter().for_each(f);
        }
        Switch { subject, cases } => {
            subject.iter().for_each(&mut *f);
            for case in cases {
                case.labels.iter().for_each(&mut *f);
                case.guard.iter().for_each(&mut *f);
            }
        }
        _ => {}
    }
}

/// Nested statement lists in source order.
pub fn bodies(stmt: &Stmt) -> Vec<&[Stmt]> {
    use StmtKind::*;
    match &stmt.kind {
        If { then, otherwise, .. } => {
            let mut out = vec![then.as_slice()];
            out.extend(otherwise.as_deref());
            out
        }
        Loop(l) => vec![&l.init, &l.body, &l.otherwise],
        Switch { cases, .. } => cases.iter().map(|c| c.body.as_slice()).collect(),
        Try(t) => {
            let mut out: Vec<&[Stmt]> = vec![&t.resources, &t.body];
            out.extend(t.catches.iter().map(|c| c.body.as_slice()));
            out.push(&t.otherwise);
            out.extend(t.finally.as_deref());
            out
        }
        Block(body) => vec![body],
        Labeled(_, inner) => vec![std::slice::from_ref(inner)],
        _ => Vec::new(),
    }
}

/// Pre-order walk over statements, including nested ones.
pub fn walk_stmts<'a>(stmts: &'a [Stmt], f: &mut dyn FnMut(&'a Stmt)) {
    for stmt in stmts {
        f(stmt);
        for body in bodies(stmt) {
            walk_stmts(body, f);
        }
    }
}

/// Every expression of a function body, including nested ones but not nested functions.
pub fn walk_body<'a>(body: &'a [Stmt], f: &mut dyn FnMut(&'a Expr)) {
    body.iter().for_each(|s| stmt_exprs(s, &mut |e| walk_expr(e, f)));
}
