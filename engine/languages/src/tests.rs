//! Lowering tests: one snippet per language, checked against a compact rendering of the IR.

use crate::{frontend, lexical_info, lower, parse};
use codeforge_core::{Language, LineIndex};
use codeforge_ir::*;

fn module(language: Language, source: &str) -> Module {
    lower(language, &parse(language, "test", source), source)
}

fn function<'m>(m: &'m Module, name: &str) -> &'m Function {
    m.functions.iter().find(|f| &*f.name == name).unwrap_or_else(|| {
        panic!("no function {name} in {:?}", m.functions.iter().map(|f| &f.name).collect::<Vec<_>>())
    })
}

/// Renders statements as nested s-expressions.
fn show(stmts: &[Stmt]) -> String {
    stmts.iter().map(show_stmt).collect::<Vec<_>>().join(" ")
}

fn names(bindings: &[Binding]) -> String {
    bindings.iter().map(|b| b.name.to_string()).collect::<Vec<_>>().join(",")
}

fn show_stmt(stmt: &Stmt) -> String {
    let opt = |e: &Option<Expr>| e.as_ref().map(show_expr).unwrap_or_default();
    match &stmt.kind {
        StmtKind::Expr(e) => show_expr(e),
        StmtKind::Let { bindings, init, managed, .. } => {
            format!("(let{} {} {})", if *managed { "!" } else { "" }, names(bindings), opt(init))
        }
        StmtKind::If { cond, then, otherwise } => match otherwise {
            Some(o) => format!("(if {} [{}] [{}])", show_expr(cond), show(then), show(o)),
            None => format!("(if {} [{}])", show_expr(cond), show(then)),
        },
        StmtKind::Loop(l) => {
            let head = match l.kind {
                LoopKind::ForEach => format!("{} {}", names(&l.bindings), opt(&l.iterable)),
                _ => format!("{} {}", show(&l.init), opt(&l.cond)),
            };
            format!("({:?} {} [{}])", l.kind, head.trim(), show(&l.body))
        }
        StmtKind::Switch { subject, cases } => {
            let cases = cases.iter().map(|c| {
                let labels = if c.is_default {
                    "_".into()
                } else {
                    c.labels.iter().map(show_expr).collect::<Vec<_>>().join("|")
                };
                format!("{labels}{}[{}]", if c.falls_through { "↓" } else { "" }, show(&c.body))
            });
            format!("(switch {} {})", opt(subject), cases.collect::<Vec<_>>().join(" "))
        }
        StmtKind::Try(t) => {
            let catches = t.catches.iter().map(|c| {
                format!(
                    " catch {}:{} [{}]",
                    c.binding.as_ref().map_or("", |b| &b.name),
                    c.types.join("|"),
                    show(&c.body)
                )
            });
            let finally = t.finally.as_ref().map(|f| format!(" finally [{}]", show(f))).unwrap_or_default();
            format!(
                "(try{} [{}]{}{finally})",
                if t.resources.is_empty() { String::new() } else { format!(" {}", show(&t.resources)) },
                show(&t.body),
                catches.collect::<String>()
            )
        }
        StmtKind::Block(b) => format!("{{{}}}", show(b)),
        StmtKind::Return(e) => format!("(return {})", opt(e)),
        StmtKind::Throw(e) => format!("(throw {})", opt(e)),
        StmtKind::Break(_) => "break".into(),
        StmtKind::Continue(_) => "continue".into(),
        StmtKind::Goto(l) => format!("(goto {l})"),
        StmtKind::Labeled(l, s) => format!("({l}: {})", show_stmt(s)),
        StmtKind::Defer(e) => format!("(defer {})", show_expr(e)),
        StmtKind::OuterNames(n) => format!("(outer {})", n.join(",")),
        StmtKind::LocalFunction(id) => format!("(fn {id})"),
    }
}

fn show_expr(e: &Expr) -> String {
    let list = |items: &[Expr]| items.iter().map(show_expr).collect::<Vec<_>>().join(" ");
    let args = |args: &[Arg]| {
        let args = args.iter().map(|a| match &a.name {
            Some(n) => format!("{n}={}", show_expr(&a.value)),
            None => show_expr(&a.value),
        });
        args.collect::<Vec<_>>().join(" ")
    };
    match &e.kind {
        ExprKind::Name(n, _) => n.to_string(),
        ExprKind::This => "this".into(),
        ExprKind::Literal(Literal::Str(s)) => format!("'{s}'"),
        ExprKind::Literal(Literal::Num(s) | Literal::Other(s)) => s.to_string(),
        ExprKind::Literal(Literal::Bool(b)) => b.to_string(),
        ExprKind::Literal(Literal::Null) => "null".into(),
        ExprKind::Template(p) => format!("`{}`", list(p)),
        ExprKind::Call { callee, args: a } => format!("{}({})", show_expr(callee), args(a)),
        ExprKind::New { ty, args: a } => format!("new {ty}({})", args(a)),
        ExprKind::Member { object, property } => format!("{}.{property}", show_expr(object)),
        ExprKind::Index { object, index } => format!("{}[{}]", show_expr(object), show_expr(index)),
        ExprKind::Binary { op, left, right } => format!("({op:?} {} {})", show_expr(left), show_expr(right)),
        ExprKind::Unary { op, operand } => format!("({op:?} {})", show_expr(operand)),
        ExprKind::Assign { target, op, value } => {
            format!(
                "({}= {} {})",
                op.map(|o| format!("{o:?}")).unwrap_or_default(),
                show_expr(target),
                show_expr(value)
            )
        }
        ExprKind::Bind { bindings, value, .. } => format!("(bind {} {})", names(bindings), show_expr(value)),
        ExprKind::Conditional { cond, then, otherwise } => {
            format!("(? {} {} {})", show_expr(cond), show_expr(then), show_expr(otherwise))
        }
        ExprKind::Lambda(id) => format!("λ{id}"),
        ExprKind::Sequence(i) => format!("[{}]", list(i)),
        ExprKind::Map(entries) => {
            let entries = entries.iter().map(|(k, v)| format!("{}:{}", show_expr(k), show_expr(v)));
            format!("{{{}}}", entries.collect::<Vec<_>>().join(" "))
        }
        ExprKind::Cast { value, .. } => show_expr(value),
        ExprKind::Block(b) => format!("⟨{}⟩", show(b)),
        ExprKind::Comprehension { clauses, conditions, element } => {
            let clauses = clauses.iter().map(|(b, i)| format!("{} in {}", names(b), show_expr(i)));
            format!("(comp {} {} if {})", show_expr(element), clauses.collect::<Vec<_>>().join(" "), list(conditions))
        }
        ExprKind::Other(i) => format!("<{}>", list(i)),
    }
}

#[track_caller]
fn check_body(language: Language, source: &str, name: &str, expected: &str) {
    let m = module(language, source);
    assert!(m.syntax_errors.is_empty(), "syntax errors in fixture: {:?}", m.syntax_errors);
    let actual = show(function(&m, name).body.as_ref().expect("body"));
    assert_eq!(actual, expected);
}

#[test]
fn java_control_flow_and_calls() {
    check_body(
        Language::Java,
        r#"class A { String f(String q) {
            for (int i = 0; i < 3; i++) { if (i == 1) continue; else break; }
            for (String s : list) x += s.length();
            try (InputStream in = new FileInputStream("a")) { in.read(); } catch (IOException | X e) { throw new R(e); } finally { z(); }
            switch (a) { case 1: b(); break; default: c(); }
            var y = switch (a) { case 1, 2 -> 3; default -> { yield 4; } };
            Runnable r = () -> foo(1);
            return a ? (String) b : "a" + q;
        } }"#,
        "f",
        "(For (let i 0) (Lt i 3) [(if (Eq i 1) [continue] [break])]) (ForEach s list [(Add= x s.length())]) \
         (try (let! in new FileInputStream('a')) [in.read()] catch e:IOException|X [(throw new R(e))] finally [z()]) \
         (switch a 1↓[b() break] _↓[c()]) (let y ⟨(switch a 1|2[3] _[{4 break}])⟩) (let r λ2) (return (? a b (Add 'a' q)))",
    );
}

#[test]
fn java_declarations() {
    let m = module(
        Language::Java,
        r#"package a.b; import java.util.List; import x.y.*;
        @Service public class A<T> extends q.B implements C { private static final String K = "x"; int a, b = 2;
          public A(int x) { super(x); this.a = x; } @GetMapping("/x") public String f(@RequestParam("q") String q, int... r) { return q; } }
        record R(int n) {}"#,
    );
    assert_eq!(m.namespace.as_deref(), Some("a.b"));
    assert_eq!((&*m.imports[0].module, &*m.imports[0].names[0].local), ("java.util", "List"));
    assert!(m.imports[1].wildcard);
    let a = &m.types[0];
    assert_eq!(a.supertypes.iter().map(|s| &**s).collect::<Vec<_>>(), ["B", "C"]);
    assert_eq!(a.fields.iter().map(|f| &*f.name).collect::<Vec<_>>(), ["K", "a", "b"]);
    assert!(a.fields[0].modifiers.private && a.fields[0].modifiers.is_const);
    let f = function(&m, "f");
    assert_eq!(&*f.annotations[0].name, "GetMapping");
    assert_eq!(&*f.params[0].annotations[0].name, "RequestParam");
    assert!(f.params[1].variadic && f.params[1].ty.as_deref() == Some("int[]"));
    assert_eq!(m.functions[1].kind, FunctionKind::Constructor);
    assert_eq!(&*m.types[1].fields[0].name, "n");
}

#[test]
fn python_statements() {
    check_body(
        Language::Python,
        r#"
def f(a, b=1, *args, **kw):
    x = y = a.b[0]
    x, z = 1, 2
    if a and not b: pass
    elif c in d: return f"x{a}y"
    else: raise E("x")
    for i, j in g(): continue
    while (n := f()): del x
    with open("a") as fh: fh.read()
    try: a()
    except (E, F) as e: b()
    finally: c()
    l = [i for i in x if i]
    return "a" % (x, *y) if x < 1 else {"a": 1}
"#,
        "f",
        "(= x (= y a.b[0])) (= [x z] [1 2]) (if (And a (Not b)) [] [(if (Eq c d) [(return `'x' a 'y'`)] [(throw E('x'))])]) \
         (ForEach i,j g() [continue]) (While (= n f()) [<x>]) {(let! fh open('a')) fh.read()} \
         (try [a()] catch e:E|F [b()] finally [c()]) (= l (comp i i in x if i)) (return (? (Lt x 1) (Rem 'a' [x y]) {'a':1}))",
    );
}

#[test]
fn python_declarations() {
    let m = module(
        Language::Python,
        "import os.path, sys as s\nfrom a.b import c as d, e\nfrom . import x\n@app.route('/x')\ndef f(q: str): pass\nclass A(B, metaclass=C):\n    z = 1\n    def __init__(self, v): self.v = v\n    @staticmethod\n    async def m(p): pass\n",
    );
    assert_eq!(m.imports[0].alias.as_deref(), Some("os"));
    assert_eq!(m.imports[1].alias.as_deref(), Some("s"));
    assert_eq!((&*m.imports[2].names[0].name, &*m.imports[2].names[0].local), ("c", "d"));
    assert_eq!(&*m.imports[3].module, ".");
    let f = function(&m, "f");
    assert_eq!(&*f.annotations[0].name, "app.route");
    assert_eq!(f.annotations[0].args[0].value.as_str(), Some("/x"));
    assert_eq!(f.params[0].ty.as_deref(), Some("str"));
    let a = &m.types[0];
    assert_eq!(a.supertypes.len(), 1);
    assert_eq!(&*a.fields[0].name, "z");
    assert_eq!(a.methods.len(), 2);
    let init = function(&m, "__init__");
    assert!(init.kind == FunctionKind::Constructor && init.params[0].receiver);
    let method = function(&m, "m");
    assert!(method.modifiers.is_static && method.modifiers.is_async && !method.params[0].receiver);
}

#[test]
fn javascript_statements_and_modules() {
    let source = r#"
        import a, {b as c} from "m"; import * as n from 'k'; const {exec: run} = require("child_process");
        const f = async ({q}, [e] = []) => { w.innerHTML = `a${q}c`; for (const i of a) { } return n?.z[1]; };
        class A extends B { x = 1; #p = 2; constructor() { super(); this.x = 1; } get v() { return 1; } }
        const o = {a: 1, q, m() {}, [k]: 2, h: () => 1};
        export function g() { try { a(); } catch (e) { b(); } switch (a) { case 1: b(); break; default: c(); } }
    "#;
    let m = module(Language::JavaScript, source);
    assert!(m.syntax_errors.is_empty());
    assert_eq!(&*m.imports[0].names[0].name, "default");
    assert_eq!(m.imports[1].alias.as_deref(), Some("n"));
    assert_eq!((&*m.imports[2].module, &*m.imports[2].names[0].local), ("child_process", "run"));
    let f = function(&m, "f");
    assert_eq!(names(&f.params[0].bindings), "q");
    assert_eq!(show(f.body.as_ref().unwrap()), "(= w.innerHTML `'a' q 'c'`) (ForEach i a []) (return n.z[1])");
    assert!(function(&m, "g").modifiers.public);
    assert_eq!(
        show(function(&m, "g").body.as_ref().unwrap()),
        "(try [a()] catch e: [b()]) (switch a 1↓[b() break] _↓[c()])"
    );
    assert_eq!(m.types[0].fields.len(), 2);
    assert_eq!(m.types[0].methods.len(), 2);
    assert_eq!(function(&m, "h").kind, FunctionKind::Lambda);
}

#[test]
fn typescript_classes_and_decorators() {
    let m = module(
        Language::TypeScript,
        r#"export class A<T> extends B implements C {
            private x: string = "1";
            constructor(private readonly db: Db) { super(); }
            @Get(':id') async find(@Param('id') id: string, n?: number): Promise<void> { await this.db.query(id); }
        }
        interface I { a: string; m(): void }
        type T1 = string; enum E { A = 1 } namespace N { export function q() {} }"#,
    );
    assert!(m.syntax_errors.is_empty());
    let a = &m.types[0];
    assert!(a.modifiers.public);
    assert_eq!(a.supertypes.iter().map(|s| &**s).collect::<Vec<_>>(), ["B", "C"]);
    assert_eq!(a.fields[1].ty.as_deref(), Some("Db"));
    let find = function(&m, "find");
    assert_eq!((&*find.annotations[0].name, &*find.params[0].annotations[0].name), ("Get", "Param"));
    assert_eq!(show(find.body.as_ref().unwrap()), "this.db.query(id)");
}

#[test]
fn tsx_parses_with_its_own_grammar() {
    let source = "const V = (p: P) => <div dangerouslySetInnerHTML={{__html: p.x}}><b>{p.y}</b></div>;";
    let tree = parse(Language::TypeScript, "a.tsx", source);
    let m = lower(Language::TypeScript, &tree, source);
    assert!(m.syntax_errors.is_empty());
    assert!(
        show(function(&m, "V").body.as_ref().unwrap()).contains("(= jsx.dangerouslySetInnerHTML <{'__html':p.x}>)")
    );
}

#[test]
fn c_functions_and_types() {
    let source = r#"
        #include <stdio.h>
        #include "a.h"
        typedef struct S { int a; char *b; } S;
        static char *f(const char *a, int n) {
          char buf[10] = {0}, *q = malloc(10);
          s->a = 1; *q = 2;
          for (;;) { break; }
          do { } while (0);
          switch (n) { case 1: case 2: f(a); break; default: goto end; }
          if (!a && n) return &s->b; else x = (char*)a;
          strcpy(buf, a);
        end:
          return NULL;
        }"#;
    let m = module(Language::C, source);
    assert!(m.syntax_errors.is_empty());
    assert_eq!((m.imports[0].side_effect, &*m.imports[1].module), (true, "a.h"));
    assert_eq!(m.types[0].fields[1].ty.as_deref(), Some("char*"));
    let f = function(&m, "f");
    assert!(f.modifiers.is_static && !f.modifiers.public);
    assert_eq!(f.params[0].ty.as_deref(), Some("char*"));
    assert_eq!(
        show(f.body.as_ref().unwrap()),
        "(let buf [0]) (let q malloc(10)) (= s.a 1) (= (Deref q) 2) (For  [break]) (DoWhile 0 []) \
         (switch n 1↓[] 2↓[f(a) break] _↓[(goto end)]) (if (And (Not a) n) [(return (AddressOf s.b))] [(= x a)]) \
         strcpy(buf a) (end: (return null))"
    );
}

#[test]
fn cpp_classes_namespaces_and_out_of_line_methods() {
    let source = r#"
        #include "c.h"
        namespace a::b { class C : public D { public: C(int x) : m_(x) { } int f(const std::string& s) const { return this->m_; } private: int m_ = 0; void p() {} }; }
        int C::g(int a) { auto x = new Foo(1); delete x; for (auto& e : v) { } Foo foo(1); auto l = [&](int q) { return q; };
          try { throw std::runtime_error("x"); } catch (const std::exception& e) { } catch (...) { } return std::max(a, 1); }"#;
    let m = module(Language::Cpp, source);
    assert!(m.syntax_errors.is_empty());
    assert_eq!(m.namespace.as_deref(), Some("a.b"));
    assert_eq!(m.types.len(), 1);
    assert_eq!(m.types[0].methods.len(), 4);
    assert_eq!(m.functions[1].kind, FunctionKind::Constructor);
    assert_eq!(show(m.functions[1].body.as_ref().unwrap()), "(= this.m_ x)");
    assert!(function(&m, "p").modifiers.private);
    assert_eq!(
        show(function(&m, "g").body.as_ref().unwrap()),
        "(let x new Foo(1)) delete(x) (ForEach e v []) (let foo new Foo(1)) (let l λ5) \
         (try [(throw std.runtime_error('x'))] catch e:std::exception [] catch : []) (return std.max(a 1))"
    );
}

#[test]
fn csharp_members_and_statements() {
    let source = r#"using System; using IO = System.IO;
        namespace A.B { [ApiController] public class C : D, IE { private readonly string _k = "a"; public string P { get; set; } = "x"; public int Q => 1;
          public C(int x) : base(x) { _k = x; }
          [HttpGet("x")] public async Task<int> F([FromQuery] string q, params int[] r) {
            string b = $"a{q}b"; Foo t = new(1);
            foreach (var s in r) { } using (var f = File.Open("a")) { f.Read(); } using var g = File.Open("b");
            switch (a) { case 1: case 2: b(); break; default: break; } var z = a switch { 1 => 2, _ => 3 };
            try { } catch (IOException e) { } finally { } a?.b(c); Func<int,int> l = x => x + 1; if (o is Foo h) { } return await x.Y(); } } }"#;
    let m = module(Language::CSharp, source);
    assert!(m.syntax_errors.is_empty(), "{:?}", m.syntax_errors);
    assert_eq!(m.namespace.as_deref(), Some("A.B"));
    assert_eq!(m.imports[1].alias.as_deref(), Some("IO"));
    let f = function(&m, "F");
    assert_eq!(&*f.params[0].annotations[0].name, "FromQuery");
    assert_eq!(f.params.len(), 2);
    assert_eq!(
        show(f.body.as_ref().unwrap()),
        "(let b `'a' q 'b'`) (let t new Foo(1)) (ForEach s r []) {(let! f File.Open('a')) f.Read()} (let! g File.Open('b')) \
         (switch a 1↓[] 2↓[b() break] _↓[break]) (let z ⟨(switch a 1[2] _[3])⟩) (try [] catch e:IOException [] finally []) \
         a.b(c) (let l λ4) (if (bind h o) []) (return x.Y())"
    );
}

#[test]
fn go_functions_and_declarations() {
    let source = r#"package main
import ("fmt"; h "net/http"; _ "x/y"; "github.com/a/b/v2")
type S struct { A int; *B; c, d string }
func (s *S) F(a, b string, c ...int) (x int, err error) {
  y, err := g(a); var z string; z += "a"; y++
  if err := q(); err != nil { return 0, err }
  for i := 0; i < 3; i++ { continue }
  for k, v := range m { use(k, v) }
  for { break }
  switch a { case "1", "2": b(); fallthrough; case "3": }
  defer f.Close()
  l := []int{1, 2}; o := S{A: 1}
  return
}"#;
    let m = module(Language::Go, source);
    assert!(m.syntax_errors.is_empty());
    let aliases: Vec<_> = m.imports.iter().map(|i| i.alias.as_deref()).collect();
    assert_eq!(aliases, [Some("fmt"), Some("h"), None, Some("b")]);
    assert_eq!(m.types[0].fields.len(), 3);
    assert_eq!(&*m.types[0].supertypes[0], "B");
    let f = function(&m, "F");
    assert!(f.modifiers.public && f.params[0].receiver && f.params.len() == 4);
    assert_eq!(
        show(f.body.as_ref().unwrap()),
        "(let x ) (let err ) (let y,err g(a)) (let z ) (Add= z 'a') (Step y) {(let err q()) (if (Ne err null) [(return [0 err])])} \
         (For (let i 0) (Lt i 3) [continue]) (ForEach k,v m [use(k v)]) (While  [break]) \
         (switch a '1'|'2'↓[b()] '3'[]) (defer f.Close()) (let l [1 2]) (let o new S(A=1)) (return )"
    );
}

#[test]
fn rust_items_and_tail_expressions() {
    let source = r#"
        use std::{fs, io::{self, Read as R}}; use a::*; mod m;
        pub struct S { a: i32 }
        impl Tr for S { fn m(&self) -> i32 { self.a } }
        #[get("/")] pub async fn f(mut a: i32, (c, d): (i32, i32), Query(q): Query<X>) -> Result<i32, E> {
            let (p, r) = z; let Some(k) = o else { return Err(1) };
            if let Some(v) = o { g(v)?; }
            while let Some(x) = it.next() { }
            let s = |u: i32| u + 1;
            format!("{} {q}", a);
            match a { 1 => Ok(1), n if n > 1 => { c() } _ => Err(2) }
        }"#;
    let m = module(Language::Rust, source);
    assert!(m.syntax_errors.is_empty());
    let imported: Vec<_> = m.imports.iter().flat_map(|i| &i.names).map(|n| &*n.local).collect();
    assert_eq!(imported, ["fs", "io", "R"]);
    assert_eq!(&*m.types[0].supertypes[0], "Tr");
    assert_eq!(show(function(&m, "m").body.as_ref().unwrap()), "(return self.a)");
    let f = function(&m, "f");
    assert_eq!(&*f.annotations[0].name, "get");
    assert_eq!(names(&f.params[2].bindings), "q");
    assert_eq!(
        show(f.body.as_ref().unwrap()),
        "(let p,r z) (if <> [(return Err(1))]) (let k o) (if (bind v o) [g(v)]) (While (bind x it.next()) []) (let s λ3) \
         format!('{} {q}' a q) (switch a <>[(return Ok(1))] <>[(return c())] _[(return Err(2))])"
    );
}

#[test]
fn php_statements_and_classes() {
    let source = r#"<?php
        namespace A\B; use C\D as E; require_once __DIR__ . "/a.php";
        class A extends B { use T; private ?string $x = "a"; public function __construct(private Db $db) { $this->x = 1; } public static function s() { return self::$q; } }
        function f($a, $b = 1) { global $g; $x = $_GET['a']; $x .= "b$x {$a->b} c"; if ($a) { } elseif ($b) { } else { }
          foreach ($a as $k => $v) { } echo $x, "a"; $o = new Foo(1); $o->m($x)->n; Foo::bar($x); `ls $x`; [$l, $m] = $n; exit(1); }
        ?><b><?= $x ?></b>"#;
    let m = module(Language::Php, source);
    assert!(m.syntax_errors.is_empty());
    assert_eq!((&*m.imports[0].module, &*m.imports[0].names[0].local), ("C", "E"));
    assert_eq!(&*m.imports[1].module, "a.php");
    assert_eq!(m.types[0].fields.iter().map(|f| &*f.name).collect::<Vec<_>>(), ["x", "db"]);
    assert_eq!(
        show(function(&m, "f").body.as_ref().unwrap()),
        "(outer g) (= x _GET['a']) (Concat= x `'b' x ' ' a.b ' c'`) (if a [] [(if b [] [])]) (ForEach k,v a []) echo(x 'a') \
         (= o new Foo(1)) o.m(x).n Foo.bar(x) shell_exec(`'ls ' x`) (= [l m] n) exit(1)"
    );
    assert!(show(m.functions[0].body.as_ref().unwrap()).ends_with("echo(x)"));
}

#[test]
fn kotlin_declarations_and_expressions() {
    let source = r#"package a.b
import a.b.C as Z
@Service
class A(private val x: Int, y: String = "a") : B(1), C {
  val p: String = "k"
  companion object { const val K = "x"; fun s() {}
  }
  @Get("/x") override suspend fun f(@Param("a") a: String, vararg b: Int): Int {
    var d: Int = 2; d += 1; val (m, n) = pr
    for (i in 0..3) { continue }
    when (a) { 1, 2 -> b(); else -> d() }
    val v = if (a > 1) 1 else 2
    try { a() } catch (e: E) { b() } finally { c() }
    val s = "a${b}c$d!"
    li.map { it + 1 }.filter({ x -> x })
    val r = a?.b ?: c!!
    return 1
  }
  fun e() = 1
}
"#;
    let m = module(Language::Kotlin, source);
    assert!(m.syntax_errors.is_empty(), "{:?}", m.syntax_errors);
    assert_eq!(&*m.imports[0].names[0].local, "Z");
    let a = &m.types[0];
    assert_eq!(a.fields.iter().map(|f| &*f.name).collect::<Vec<_>>(), ["x", "y", "p", "K"]);
    let f = function(&m, "f");
    assert_eq!((&*f.params[0].annotations[0].name, f.params[1].variadic), ("Param", true));
    assert_eq!(f.return_type.as_deref(), Some("Int"));
    assert_eq!(show(function(&m, "e").body.as_ref().unwrap()), "(return 1)");
    assert_eq!(
        show(f.body.as_ref().unwrap()),
        "(let d 2) (Add= d 1) (let m,n pr) (ForEach i <0 3> [continue]) (switch a 1|2[b()] _[d()]) \
         (let v ⟨(if (Gt a 1) [1] [2])⟩) (try [a()] catch e:E [b()] finally [c()]) (let s `'a' b 'c' d '!'`) \
         li.map(λ3).filter(λ4) (let r (Coalesce a.b (Other c))) (return 1)"
    );
}

#[test]
fn lua_functions_and_loops() {
    let source = r#"
        local m = require("mod")
        local function f(x, ...) local a, b = 1, "x"; t["y"] = 4; return x .. "a", y end
        function M:h(a) self.x = a end
        if a == 1 then b() elseif not c then d() else e() end
        for i = 1, 10 do break end for k, v in pairs(t) do print(k) end
        repeat z() until done
    "#;
    let m = module(Language::Lua, source);
    assert!(m.syntax_errors.is_empty());
    assert_eq!(m.imports[0].alias.as_deref(), Some("m"));
    assert_eq!(
        show(function(&m, "f").body.as_ref().unwrap()),
        "(let a 1) (let b 'x') (= t['y'] 4) (return [(Concat x 'a') y])"
    );
    assert_eq!(&*m.types[0].name, "M");
    assert!(function(&m, "h").params[0].receiver);
    assert_eq!(
        show(m.functions[0].body.as_ref().unwrap()),
        "(fn 1) (if (Eq a 1) [b()] [(if (Not c) [d()] [e()])]) (ForEach i <1 10> [break]) (ForEach k,v pairs(t) [print(k)]) \
         (DoWhile (Not done) [z()])"
    );
}

#[test]
fn sql_has_no_ir_but_parses() {
    assert!(!frontend(Language::Sql).has_ir());
    let m = module(Language::Sql, "DELETE FROM users;");
    assert!(m.syntax_errors.is_empty() && m.functions.len() == 1);
}

#[test]
fn syntax_errors_are_located_and_do_not_stop_the_analysis() {
    let m = module(Language::Java, "class A { void f() { int x = ; } void g() { h(); } }");
    assert!(!m.syntax_errors.is_empty());
    assert_eq!(show(function(&m, "g").body.as_ref().unwrap()), "h()");
}

#[test]
fn deep_nesting_does_not_overflow_the_stack() {
    let source = format!("x = {}y{}", "(".repeat(5000), ")".repeat(5000));
    let m = std::thread::Builder::new()
        .stack_size(32 << 20)
        .spawn(move || module(Language::Python, &source))
        .unwrap()
        .join()
        .unwrap();
    let mut found = false;
    visit::walk_body(m.functions[0].body.as_ref().unwrap(), &mut |e| found |= e.as_name().is_some_and(|n| &**n == "y"));
    assert!(found, "identifiers below the limit are kept");
}

#[test]
fn lexical_info_classifies_lines_and_normalises_literals() {
    let source = "# note\nx = 'a'  # trailing\n\ny = 2\n";
    let tree = parse(Language::Python, "a.py", source);
    let info = lexical_info(tree.root_node(), source, &LineIndex::new(source));
    assert_eq!((info.total_lines, info.code_lines, info.comment_lines), (4, 2, 1));
    assert_eq!(info.comments.len(), 2);
    let hashes: Vec<_> = info.tokens.iter().map(|t| t.hash).collect();
    assert_eq!(hashes.len(), 6);
    assert_eq!(hashes[2], hashes[5], "literals compare equal");
}

#[test]
fn every_language_has_a_consistent_frontend() {
    for language in Language::ALL {
        let front = frontend(language);
        assert_eq!(front.language(), language);
        assert!(!front.capabilities().limitations.is_empty(), "{language} must document its limits");
        let tree = parse(language, "", "");
        assert!(!tree.root_node().has_error());
    }
}
