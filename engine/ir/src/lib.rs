//! CodeForge intermediate representation.
//!
//! Every language frontend lowers its syntax tree into this structured, expression-oriented
//! tree. Control-flow and data-flow analyses run on the IR only, so they work for each
//! language that has a frontend. Constructs without a dedicated node become
//! [`ExprKind::Other`], which keeps their operands: data still flows through them.
//!
//! The IR deliberately stays close to the source. It keeps calls, member paths, annotations
//! and type names as written, because the rules match on them.

use codeforge_core::{Language, Name, Span};
use serde::{Deserialize, Serialize};

pub mod visit;

pub type FunctionId = u32;
pub type TypeId = u32;
/// Index into [`Module::variables`], filled in by the semantic pass.
pub type VarId = u32;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Module {
    pub language: Language,
    /// Package or namespace, `.`-separated.
    pub namespace: Option<Name>,
    pub imports: Vec<Import>,
    pub types: Vec<TypeDecl>,
    /// `functions[0]` is the synthetic module initialiser holding top-level statements.
    pub functions: Vec<Function>,
    /// Empty until `codeforge_semantic::resolve` has run.
    pub variables: Vec<Variable>,
    pub syntax_errors: Vec<Span>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Import {
    /// Module path as written, without quotes. Nested separators are kept (`a.b`, `./x`, `std::fs`).
    pub module: Name,
    /// Imported members. Empty when the module itself is imported.
    pub names: Vec<ImportedName>,
    /// Local name bound to the module itself (`import numpy as np`, `const fs = require("fs")`).
    pub alias: Option<Name>,
    pub wildcard: bool,
    /// Executed or included for its side effects, or re-exported. Never reported as unused.
    pub side_effect: bool,
    /// Not needed when the file is loaded: type-only imports and imports inside functions.
    pub deferred: bool,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ImportedName {
    pub name: Name,
    pub local: Name,
    pub span: Span,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TypeKind {
    Class,
    Interface,
    Struct,
    Enum,
    Trait,
    Record,
    Object,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TypeDecl {
    pub name: Name,
    pub kind: TypeKind,
    /// Base names of superclasses, interfaces and traits.
    pub supertypes: Vec<Name>,
    pub fields: Vec<Field>,
    pub methods: Vec<FunctionId>,
    pub annotations: Vec<Annotation>,
    pub modifiers: Modifiers,
    pub outer: Option<TypeId>,
    pub span: Span,
    pub name_span: Span,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Field {
    pub name: Name,
    pub ty: Option<Name>,
    pub init: Option<Expr>,
    pub annotations: Vec<Annotation>,
    pub modifiers: Modifiers,
    pub span: Span,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum FunctionKind {
    /// Top-level statements of a file.
    ModuleInit,
    Function,
    Method,
    Constructor,
    /// Lambda, closure, arrow function or anonymous function.
    Lambda,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Function {
    pub name: Name,
    pub kind: FunctionKind,
    pub owner: Option<TypeId>,
    /// Lexically enclosing function.
    pub parent: Option<FunctionId>,
    pub params: Vec<Param>,
    pub return_type: Option<Name>,
    pub annotations: Vec<Annotation>,
    pub modifiers: Modifiers,
    /// `None` for abstract methods, interface members and prototypes.
    pub body: Option<Vec<Stmt>>,
    pub span: Span,
    pub name_span: Span,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Param {
    /// More than one binding when the parameter is destructured.
    pub bindings: Vec<Binding>,
    pub ty: Option<Name>,
    pub default: Option<Expr>,
    pub annotations: Vec<Annotation>,
    pub variadic: bool,
    /// The `self`/`this` parameter where the language spells it out.
    pub receiver: bool,
    pub span: Span,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Annotation {
    pub name: Name,
    pub args: Vec<Arg>,
    pub span: Span,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Modifiers {
    /// Visible outside of the file or type (`public`, `export`, `pub`, capitalised Go name).
    pub public: bool,
    pub private: bool,
    pub is_static: bool,
    pub is_abstract: bool,
    pub is_async: bool,
    pub is_override: bool,
    /// `final`, `const`, `val`, `readonly`.
    pub is_const: bool,
}

/// A name introduced by a declaration.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Binding {
    pub name: Name,
    pub ty: Option<Name>,
    pub var: Option<VarId>,
    pub span: Span,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum VariableKind {
    Local,
    Param,
    Receiver,
    Loop,
    Catch,
    /// Declared at file level.
    Global,
    /// Bound by an import statement.
    Import,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Variable {
    pub name: Name,
    pub kind: VariableKind,
    pub function: FunctionId,
    pub ty: Option<Name>,
    pub span: Span,
    pub reads: u32,
    /// Assignments after the declaration.
    pub writes: u32,
    /// Accessed from a function nested inside the declaring one.
    pub captured: bool,
    /// Address taken, declared `global`, or otherwise modified in ways the IR cannot track.
    pub escapes: bool,
    /// One of several names of a destructuring declaration.
    pub destructured: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Stmt {
    pub kind: StmtKind,
    pub span: Span,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum LoopKind {
    While,
    /// Body runs before the condition is tested.
    DoWhile,
    For,
    ForEach,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum StmtKind {
    Expr(Expr),
    Let {
        bindings: Vec<Binding>,
        init: Option<Expr>,
        /// The names are parts of `init` instead of `init` itself.
        destructure: bool,
        /// Function-scoped (`var`, Python) rather than block-scoped.
        hoisted: bool,
        /// Opened by `using`, `with`, try-with-resources: closed automatically.
        managed: bool,
        /// Keeps its value between calls (`static` locals).
        persistent: bool,
    },
    If {
        cond: Expr,
        then: Vec<Stmt>,
        /// `None` when there is no else branch at all.
        otherwise: Option<Vec<Stmt>>,
    },
    Loop(Box<Loop>),
    Switch {
        subject: Option<Expr>,
        cases: Vec<Case>,
    },
    Try(Box<Try>),
    Block(Vec<Stmt>),
    Return(Option<Expr>),
    Throw(Option<Expr>),
    Break(Option<Name>),
    Continue(Option<Name>),
    Goto(Name),
    Labeled(Name, Box<Stmt>),
    /// Runs when the function exits (Go `defer`).
    Defer(Expr),
    /// Names declared `global`/`nonlocal`: they refer to an outer scope.
    OuterNames(Vec<Name>),
    /// A nested named function, which also binds its name in this scope.
    LocalFunction(FunctionId),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Loop {
    pub kind: LoopKind,
    pub init: Vec<Stmt>,
    pub cond: Option<Expr>,
    pub update: Vec<Expr>,
    /// `for each` variables and the iterated value.
    pub bindings: Vec<Binding>,
    pub iterable: Option<Expr>,
    /// The loop assigns existing variables instead of declaring new ones.
    pub reuses_bindings: bool,
    pub body: Vec<Stmt>,
    /// Python `for ... else`.
    pub otherwise: Vec<Stmt>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Case {
    /// Empty for the default case.
    pub labels: Vec<Expr>,
    pub is_default: bool,
    pub guard: Option<Expr>,
    /// Names bound by the pattern.
    pub bindings: Vec<Binding>,
    pub body: Vec<Stmt>,
    /// Control continues into the next case when the body completes normally.
    pub falls_through: bool,
    pub span: Span,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Try {
    pub resources: Vec<Stmt>,
    pub body: Vec<Stmt>,
    pub catches: Vec<Catch>,
    pub otherwise: Vec<Stmt>,
    pub finally: Option<Vec<Stmt>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Catch {
    /// Empty when everything is caught.
    pub types: Vec<Name>,
    pub binding: Option<Binding>,
    pub body: Vec<Stmt>,
    pub span: Span,
}

/// Type in [`Catch::types`] for exceptions that a context manager swallows deliberately
/// (`with suppress(...)`). There is no handler in the source.
pub const SUPPRESSED: &str = "<suppressed>";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Expr {
    pub kind: ExprKind,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum Literal {
    /// Text without quotes. Escape sequences are kept as written.
    Str(Name),
    /// Number as written.
    Num(Name),
    Bool(bool),
    Null,
    /// Regular expressions, symbols and similar opaque constants.
    Other(Name),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum BinaryOp {
    Add,
    Sub,
    Mul,
    Div,
    Rem,
    /// Dedicated string concatenation operators (PHP `.`, Lua `..`, SQL `||`).
    Concat,
    And,
    Or,
    /// `??`, `?:` with a default value.
    Coalesce,
    Eq,
    Ne,
    /// `===` and Python/Kotlin identity comparison.
    Identical,
    NotIdentical,
    Lt,
    Le,
    Gt,
    Ge,
    /// Bitwise operators and shifts.
    Bits,
    Other,
}

impl BinaryOp {
    /// The result is a boolean and carries no attacker-controlled text.
    pub fn is_comparison(self) -> bool {
        use BinaryOp::*;
        matches!(self, Eq | Ne | Identical | NotIdentical | Lt | Le | Gt | Ge)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum UnaryOp {
    Not,
    Neg,
    /// `++`/`--`, prefix or postfix.
    Step,
    AddressOf,
    Deref,
    Other,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Arg {
    pub name: Option<Name>,
    pub value: Expr,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum ExprKind {
    Name(Name, Option<VarId>),
    /// `this`, `self` where it is a keyword.
    This,
    Literal(Literal),
    /// Interpolated string. Constant parts are string literals.
    Template(Vec<Expr>),
    Call {
        callee: Box<Expr>,
        args: Vec<Arg>,
    },
    New {
        ty: Name,
        args: Vec<Arg>,
    },
    Member {
        object: Box<Expr>,
        property: Name,
    },
    Index {
        object: Box<Expr>,
        index: Box<Expr>,
    },
    Binary {
        op: BinaryOp,
        left: Box<Expr>,
        right: Box<Expr>,
    },
    Unary {
        op: UnaryOp,
        operand: Box<Expr>,
    },
    Assign {
        target: Box<Expr>,
        /// Set for compound assignment.
        op: Option<BinaryOp>,
        value: Box<Expr>,
    },
    /// Declaration in expression position (`if let`, walrus, pattern binding).
    Bind {
        bindings: Vec<Binding>,
        value: Box<Expr>,
        destructure: bool,
    },
    Conditional {
        cond: Box<Expr>,
        then: Box<Expr>,
        otherwise: Box<Expr>,
    },
    Lambda(FunctionId),
    /// Array, list, tuple or set.
    Sequence(Vec<Expr>),
    /// Object, map or struct literal.
    Map(Vec<(Expr, Expr)>),
    Cast {
        ty: Name,
        value: Box<Expr>,
    },
    /// Statement-like expression (`match`, block, `if` in expression position).
    /// Statements that produce the value end in [`StmtKind::Expr`].
    Block(Vec<Stmt>),
    /// List/dict/set comprehension or generator.
    Comprehension {
        clauses: Vec<(Vec<Binding>, Expr)>,
        conditions: Vec<Expr>,
        element: Box<Expr>,
    },
    /// Anything else. Operands are kept so that data flow is not lost.
    Other(Vec<Expr>),
}

impl Expr {
    pub fn new(kind: ExprKind, span: Span) -> Expr {
        Expr { kind, span }
    }

    /// Dotted path of a name or member chain, e.g. `a.b.c`. Calls and indexing inside the
    /// chain are kept as `a.b().c` and `a[].b`; other bases are written as `?`.
    pub fn path(&self) -> Option<String> {
        fn write(e: &Expr, out: &mut String) -> bool {
            match &e.kind {
                ExprKind::Name(name, _) => out.push_str(name),
                ExprKind::This => out.push_str("this"),
                ExprKind::Member { object, property } => {
                    if !write(object, out) {
                        out.push('?');
                    }
                    out.push('.');
                    out.push_str(property);
                }
                ExprKind::Call { callee, .. } => {
                    if !write(callee, out) {
                        out.push('?');
                    }
                    out.push_str("()");
                }
                ExprKind::New { ty, .. } => {
                    out.push_str(ty);
                    out.push_str("()");
                }
                ExprKind::Index { object, .. } => {
                    if !write(object, out) {
                        out.push('?');
                    }
                    out.push_str("[]");
                }
                ExprKind::Cast { value, .. } => return write(value, out),
                _ => return false,
            }
            true
        }
        let mut out = String::new();
        write(self, &mut out).then_some(out)
    }

    pub fn as_str(&self) -> Option<&str> {
        match &self.kind {
            ExprKind::Literal(Literal::Str(s)) => Some(s),
            _ => None,
        }
    }

    pub fn as_name(&self) -> Option<&Name> {
        match &self.kind {
            ExprKind::Name(name, _) => Some(name),
            _ => None,
        }
    }

    pub fn is_literal(&self) -> bool {
        matches!(self.kind, ExprKind::Literal(_))
    }
}

/// Last segment of a type or path without generics: `java.util.List<T>` becomes `List`.
pub fn base_type_name(ty: &str) -> &str {
    const QUALIFIERS: &[&str] =
        &["mut ", "const ", "dyn ", "impl ", "struct ", "class ", "enum ", "final ", "volatile "];
    let mut ty = ty.trim().trim_start_matches(['&', '*', '?', '\\']).trim();
    if ty.starts_with('\'') {
        // Rust lifetime
        ty = ty.split_once(' ').map_or("", |(_, rest)| rest);
    }
    while let Some(rest) = QUALIFIERS.iter().find_map(|q| ty.strip_prefix(q)) {
        ty = rest.trim();
    }
    let end = ty.find(['<', '[', '(', '?', '*', '&', ' ']).unwrap_or(ty.len());
    let ty = &ty[..end];
    ty.rsplit(['.', ':', '\\', '/']).next().unwrap_or(ty)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_types_to_their_base_name() {
        for (input, expected) in [
            ("java.util.List<String>", "List"),
            ("&mut Foo", "Foo"),
            ("&'a dyn io::Read", "Read"),
            ("const char *", "char"),
            ("std::vector<int>", "vector"),
            ("*http.Request", "Request"),
            ("\\App\\User", "User"),
            ("String?", "String"),
            ("char *", "char"),
        ] {
            assert_eq!(base_type_name(input), expected, "{input}");
        }
    }

    #[test]
    fn paths_describe_member_chains() {
        let span = Span::default();
        let name = |n: &str| Expr::new(ExprKind::Name(n.into(), None), span);
        let call = Expr::new(
            ExprKind::Call {
                callee: Box::new(Expr::new(
                    ExprKind::Member { object: Box::new(name("a")), property: "b".into() },
                    span,
                )),
                args: vec![],
            },
            span,
        );
        let chain = Expr::new(ExprKind::Member { object: Box::new(call), property: "c".into() }, span);
        assert_eq!(chain.path().unwrap(), "a.b().c");
        assert_eq!(Expr::new(ExprKind::Literal(Literal::Null), span).path(), None);
    }
}
