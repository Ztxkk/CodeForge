//! Size and complexity metrics.

use codeforge_core::{LineIndex, Name, Span};
use codeforge_ir::*;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FunctionMetrics {
    /// Qualified with the enclosing type, e.g. `UserService.save`.
    pub name: String,
    pub span: Span,
    pub line: u32,
    /// Lines of the function without those of nested functions.
    pub lines: u32,
    pub parameters: u32,
    /// Number of independent paths: 1 plus one for each decision.
    pub cyclomatic: u32,
    /// Cost of understanding: decisions count more the deeper they are nested.
    pub cognitive: u32,
    pub nesting: u32,
    pub is_constructor: bool,
}

pub fn functions(module: &Module, index: &LineIndex) -> Vec<FunctionMetrics> {
    let lines_of = |span: Span| index.line(span.end.saturating_sub(1).max(span.start)) - index.line(span.start) + 1;
    let mut nested_lines = vec![0u32; module.functions.len()];
    for function in &module.functions {
        // Functions that share their line with the parent do not reduce it.
        if let Some(parent) = function.parent.filter(|p| *p != 0) {
            nested_lines[parent as usize] += lines_of(function.span) - 1;
        }
    }
    let mut out = Vec::new();
    for (id, function) in module.functions.iter().enumerate() {
        let Some(body) = &function.body else { continue };
        if function.kind == FunctionKind::ModuleInit {
            continue;
        }
        let mut complexity = Complexity { cyclomatic: 1, cognitive: 0, nesting: 0 };
        complexity.stmts(body, 0);
        out.push(FunctionMetrics {
            name: qualified_name(module, id as FunctionId),
            span: function.span,
            line: index.line(function.name_span.start),
            lines: lines_of(function.span).saturating_sub(nested_lines[id]).max(1),
            parameters: function.params.iter().filter(|p| !p.receiver).count() as u32,
            cyclomatic: complexity.cyclomatic,
            cognitive: complexity.cognitive,
            nesting: complexity.nesting,
            is_constructor: function.kind == FunctionKind::Constructor,
        });
    }
    out
}

pub fn qualified_name(module: &Module, id: FunctionId) -> String {
    let function = &module.functions[id as usize];
    let name: Name = if &*function.name == "<lambda>" { "anonymous function".into() } else { function.name.clone() };
    match function.owner {
        Some(owner) => format!("{}.{}", module.types[owner as usize].name, name),
        None => name.to_string(),
    }
}

struct Complexity {
    cyclomatic: u32,
    cognitive: u32,
    nesting: u32,
}

impl Complexity {
    /// A structure that branches and increases the nesting of its body.
    fn nested(&mut self, nesting: u32) {
        self.cognitive += 1 + nesting;
        self.nesting = self.nesting.max(nesting + 1);
    }

    fn stmts(&mut self, body: &[Stmt], nesting: u32) {
        for stmt in body {
            self.stmt(stmt, nesting);
        }
    }

    fn stmt(&mut self, stmt: &Stmt, nesting: u32) {
        match &stmt.kind {
            StmtKind::If { cond, then, otherwise } => {
                self.nested(nesting);
                self.if_chain(cond, then, otherwise.as_deref(), nesting);
            }
            StmtKind::Loop(l) => {
                self.cyclomatic += 1;
                self.nested(nesting);
                visit::own_exprs(stmt, &mut |e| self.expr(e, nesting, None));
                self.stmts(&l.init, nesting);
                self.stmts(&l.body, nesting + 1);
                self.stmts(&l.otherwise, nesting + 1);
            }
            StmtKind::Switch { cases, .. } => {
                self.nested(nesting);
                visit::own_exprs(stmt, &mut |e| self.expr(e, nesting, None));
                for case in cases {
                    self.cyclomatic += u32::from(!case.is_default) + u32::from(case.guard.is_some());
                    self.stmts(&case.body, nesting + 1);
                }
            }
            StmtKind::Try(t) => {
                self.stmts(&t.resources, nesting);
                self.stmts(&t.body, nesting);
                for catch in &t.catches {
                    self.cyclomatic += 1;
                    self.nested(nesting);
                    self.stmts(&catch.body, nesting + 1);
                }
                self.stmts(&t.otherwise, nesting);
                self.stmts(t.finally.as_deref().unwrap_or_default(), nesting);
            }
            StmtKind::Break(Some(_)) | StmtKind::Continue(Some(_)) | StmtKind::Goto(_) => self.cognitive += 1,
            StmtKind::Block(body) => self.stmts(body, nesting),
            StmtKind::Labeled(_, inner) => self.stmt(inner, nesting),
            _ => visit::own_exprs(stmt, &mut |e| self.expr(e, nesting, None)),
        }
    }

    /// `else if` continues the chain without adding to the nesting.
    fn if_chain(&mut self, cond: &Expr, then: &[Stmt], otherwise: Option<&[Stmt]>, nesting: u32) {
        self.cyclomatic += 1;
        self.expr(cond, nesting, None);
        self.stmts(then, nesting + 1);
        let Some(otherwise) = otherwise.filter(|o| !o.is_empty()) else { return };
        self.cognitive += 1;
        if let [Stmt { kind: StmtKind::If { cond, then, otherwise }, .. }] = otherwise {
            self.if_chain(cond, then, otherwise.as_deref(), nesting);
        } else {
            self.stmts(otherwise, nesting + 1);
        }
    }

    fn expr(&mut self, expr: &Expr, nesting: u32, parent: Option<BinaryOp>) {
        match &expr.kind {
            ExprKind::Binary { op: op @ (BinaryOp::And | BinaryOp::Or), left, right } => {
                self.cyclomatic += 1;
                // A run of the same operator reads as one condition.
                self.cognitive += u32::from(parent != Some(*op));
                self.expr(left, nesting, Some(*op));
                self.expr(right, nesting, Some(*op));
            }
            ExprKind::Conditional { cond, then, otherwise } => {
                self.cyclomatic += 1;
                self.nested(nesting);
                self.expr(cond, nesting, None);
                self.expr(then, nesting + 1, None);
                self.expr(otherwise, nesting + 1, None);
            }
            ExprKind::Comprehension { clauses, conditions, .. } => {
                self.cyclomatic += (clauses.len() + conditions.len()) as u32;
                self.nested(nesting);
                visit::children(expr, &mut |e| self.expr(e, nesting + 1, None));
            }
            ExprKind::Block(body) => self.stmts(body, nesting),
            _ => visit::children(expr, &mut |e| self.expr(e, nesting, None)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use codeforge_core::Language;

    fn measure(language: Language, source: &str) -> Vec<FunctionMetrics> {
        let tree = codeforge_languages::parse(language, "t", source);
        let module = codeforge_languages::lower(language, &tree, source);
        functions(&module, &LineIndex::new(source))
    }

    #[test]
    fn counts_decisions_and_weights_nesting() {
        let source = "def f(a, b):\n    if a and b:\n        for x in a:\n            if x:\n                g()\n    elif b:\n        h()\n    else:\n        i()\n";
        let f = &measure(Language::Python, source)[0];
        // if, and, for, if, elif
        assert_eq!(f.cyclomatic, 6);
        // if 1, and 1, for 2, if 3, elif 1, else 1
        assert_eq!(f.cognitive, 9);
        assert_eq!((f.nesting, f.lines, f.parameters), (3, 9, 2));
    }

    #[test]
    fn switches_catches_and_operator_runs() {
        let source = "class A { int f(int a) { switch (a) { case 1: return 1; case 2: return 2; default: } try { g(); } catch (E e) { } return a > 1 && a < 5 && a != 3 || a == 9 ? 1 : 0; } }";
        let f = &measure(Language::Java, source)[0];
        assert_eq!(f.name, "A.f");
        // 2 cases, catch, 3 operators, conditional
        assert_eq!(f.cyclomatic, 8);
        // switch 1, catch 1, conditional 1, || 1, && 1
        assert_eq!(f.cognitive, 5);
    }

    #[test]
    fn nested_functions_are_measured_separately() {
        let source =
            "function outer() {\n  const inner = () => {\n    if (a) { b(); }\n    c();\n  };\n  return inner;\n}\n";
        let all = measure(Language::JavaScript, source);
        let outer = all.iter().find(|f| f.name == "outer").unwrap();
        let inner = all.iter().find(|f| f.name == "inner").unwrap();
        assert_eq!((outer.lines, outer.cyclomatic), (4, 1));
        assert_eq!((inner.lines, inner.cyclomatic), (4, 2));
    }

    #[test]
    fn expression_oriented_code_counts_too() {
        let f = &measure(
            Language::Rust,
            "fn f(a: i32) -> i32 { let x = if a > 1 { match a { 2 => 1, _ => 0 } } else { 3 }; x }",
        )[0];
        assert!(f.cyclomatic >= 3, "{f:?}");
        assert_eq!(f.nesting, 2);
    }
}
