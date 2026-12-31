//! Traversal that sees every statement and expression of a function, including statements
//! inside expressions (`match`, `if` and block expressions). Nested functions are separate.

use codeforge_ir::*;

#[derive(Clone, Copy)]
pub enum Item<'a> {
    Stmt(&'a Stmt),
    Expr(&'a Expr),
}

pub fn walk<'a>(body: &'a [Stmt], f: &mut dyn FnMut(Item<'a>)) {
    for stmt in body {
        f(Item::Stmt(stmt));
        visit::own_exprs(stmt, &mut |e| walk_expr(e, f));
        for nested in visit::bodies(stmt) {
            walk(nested, f);
        }
    }
}

fn walk_expr<'a>(expr: &'a Expr, f: &mut dyn FnMut(Item<'a>)) {
    f(Item::Expr(expr));
    if let ExprKind::Block(stmts) = &expr.kind {
        walk(stmts, f);
    } else {
        visit::children(expr, &mut |child| walk_expr(child, f));
    }
}
