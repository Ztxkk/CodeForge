use codeforge_core::Language;
use codeforge_ir::*;
use codeforge_semantic::*;

fn module(language: Language, source: &str) -> Module {
    let mut m = codeforge_languages::lower(language, &codeforge_languages::parse(language, "t", source), source);
    assert!(m.syntax_errors.is_empty(), "fixture has syntax errors");
    resolve(&mut m);
    m
}

fn variables<'m>(m: &'m Module, name: &str) -> Vec<&'m Variable> {
    m.variables.iter().filter(|v| &*v.name == name).collect()
}

/// Canonical callee paths of all calls, in source order.
fn callees(m: &Module) -> Vec<String> {
    let context = Context::new(m);
    let mut found = Vec::new();
    for (id, function) in m.functions.iter().enumerate() {
        visit::walk_body(function.body.as_deref().unwrap_or_default(), &mut |e| {
            if let ExprKind::Call { callee, .. } = &e.kind {
                found.push((e.span, context.callee_path(callee, id as u32).unwrap_or_default()));
            }
        });
    }
    found.sort_by_key(|(span, _)| (span.start, std::cmp::Reverse(span.end)));
    found.into_iter().map(|(_, path)| path).collect()
}

#[test]
fn block_scopes_shadow_and_count_uses() {
    let m = module(
        Language::JavaScript,
        "function f(a) { let x = 1; { let x = 2; g(x); } x += 1; x++; const h = () => a; return h; }",
    );
    let x = variables(&m, "x");
    assert_eq!(x.len(), 2);
    assert_eq!((x[0].reads, x[0].writes), (0, 2), "the inner declaration shadows the outer one");
    assert_eq!((x[1].reads, x[1].writes), (1, 0));
    assert!(variables(&m, "a")[0].captured);
}

#[test]
fn closures_see_variables_declared_later() {
    let m = module(Language::JavaScript, "function f() { return cache.get(1); } const cache = new Map();");
    let cache = variables(&m, "cache")[0];
    assert_eq!((cache.kind, cache.reads), (VariableKind::Global, 1));
}

#[test]
fn python_assignment_creates_function_locals_unless_global() {
    let m = module(
        Language::Python,
        "n = 0\ndef a():\n    n = 1\n    return n\ndef b():\n    global n\n    n = 2\ndef c():\n    return n\n",
    );
    let n = variables(&m, "n");
    assert_eq!(n.len(), 2);
    assert_eq!((n[0].kind, n[0].reads, n[0].writes), (VariableKind::Global, 1, 1));
    assert_eq!((n[1].kind, n[1].reads, n[1].writes), (VariableKind::Local, 1, 0));
}

#[test]
fn php_functions_do_not_see_outer_variables() {
    let m = module(Language::Php, "<?php $a = 1; function f() { return $a; } $g = function() use ($a) { return $a; };");
    assert_eq!(variables(&m, "a")[0].reads, 1, "only the closure captures it");
}

#[test]
fn go_short_declarations_reuse_variables_of_the_same_scope() {
    let m = module(
        Language::Go,
        "package p\nfunc f() error { a, err := g(); b, err := g(); if true { c, err := g(); use(c, err) }; use(a, b); return err }",
    );
    let err = variables(&m, "err");
    assert_eq!(err.len(), 2);
    assert_eq!((err[0].writes, err[0].reads), (1, 1));
}

#[test]
fn bare_field_names_become_member_accesses() {
    let m =
        module(Language::Java, "class A { int n; int f(int p) { n = p; return n; } int g() { int n = 1; return n; } }");
    let paths = |name: &str| {
        let f = m.functions.iter().find(|f| &*f.name == name).unwrap();
        let mut out = Vec::new();
        visit::walk_body(f.body.as_ref().unwrap(), &mut |e| out.extend(e.path()));
        out
    };
    assert!(paths("f").contains(&"this.n".to_string()));
    assert!(!paths("g").contains(&"this.n".to_string()), "a local variable hides the field");
}

#[test]
fn canonical_paths_expand_imports_types_and_origins() {
    let java = module(
        Language::Java,
        "import java.sql.Statement; import java.security.MessageDigest;
         class A { Statement field; void f(Statement s) { s.executeQuery(q); field.execute(q); MessageDigest.getInstance(a); new Foo().run(); } }",
    );
    assert_eq!(
        callees(&java),
        [
            "java.sql.Statement.executeQuery",
            "java.sql.Statement.execute",
            "java.security.MessageDigest.getInstance",
            "Foo.run"
        ]
    );

    let python = module(
        Language::Python,
        "import subprocess as sp, sqlite3\nfrom os import system\nimport os.path\nsp.run(x)\nsystem(x)\nos.path.join(a)\nconn = sqlite3.connect('x')\ncur = conn.cursor()\ncur.execute(q)\nclass D:\n    def __init__(self):\n        self.db = sqlite3.connect('x')\n    def q(self):\n        self.db.execute('x')\n",
    );
    assert_eq!(
        callees(&python),
        [
            "subprocess.run",
            "os.system",
            "os.path.join",
            "sqlite3.connect",
            "sqlite3.connect().cursor",
            "sqlite3.connect().cursor().execute",
            "sqlite3.connect",
            "sqlite3.connect().execute",
        ]
    );

    let js = module(
        Language::JavaScript,
        "const {exec: run} = require('child_process'); import * as fs from 'node:fs'; import axios from 'axios'; run(x); fs.readFile(y); axios.get(z); /a/.exec(s);",
    );
    assert_eq!(callees(&js), ["child_process.exec", "fs.readFile", "axios.get", "?.exec"]);

    let rust = module(
        Language::Rust,
        "use std::process::Command; fn f() { Command::new(x).arg(y); let c = Command::new(x); c.spawn(); }",
    );
    assert_eq!(
        callees(&rust),
        [
            "std.process.Command.new().arg",
            "std.process.Command.new",
            "std.process.Command.new",
            "std.process.Command.spawn"
        ]
    );
}

#[test]
fn constants_follow_single_assignments_only() {
    let m = module(
        Language::Java,
        r#"class A { static final String ALG = "MD" + "5"; void f(boolean c) { String a = ALG; String b = "x"; if (c) b = "y"; g(a, b, "z" + a); } }"#,
    );
    let context = Context::new(&m);
    let mut values = Vec::new();
    let f = m.functions.iter().position(|f| &*f.name == "f").unwrap();
    visit::walk_body(m.functions[f].body.as_ref().unwrap(), &mut |e| {
        if let ExprKind::Call { args, .. } = &e.kind {
            values = args.iter().map(|a| context.constant(&a.value, f as u32)).collect();
        }
    });
    assert_eq!(values, [Some(Literal::Str("MD5".into())), None, Some(Literal::Str("zMD5".into()))]);
}

// ---- project index ----------------------------------------------------------------------

struct Project(Vec<(String, FileSymbols, Module)>);

impl Project {
    fn new(files: &[(&str, &str)]) -> Project {
        let load = |(path, source): &(&str, &str)| {
            let language = Language::from_path(std::path::Path::new(path)).unwrap();
            let m = module(language, source);
            let words: Vec<&str> = source.split(|c: char| !c.is_alphanumeric()).filter(|w| !w.is_empty()).collect();
            (path.to_string(), file_symbols(&m, words.into_iter()), m)
        };
        Project(files.iter().map(load).collect())
    }

    fn index(&self) -> ProjectIndex<'_> {
        let units = self.0.iter().map(|(path, symbols, _)| SourceUnit { path, symbols }).collect();
        let package = |language, name: &str, directory: &str| Package {
            language,
            name: name.into(),
            directory: directory.into(),
        };
        ProjectIndex::new(
            units,
            vec![package(Language::Go, "example.com/app", ""), package(Language::Rust, "my_store", "crates/store")],
        )
    }

    /// Resolves the first call named `call` inside `function` and renders the targets.
    fn targets(&self, file: &str, function: &str, call: &str) -> Vec<String> {
        let index = self.index();
        let file_id = self.0.iter().position(|(p, ..)| p == file).unwrap();
        let m = &self.0[file_id].2;
        let context = Context::new(m);
        let f = m.functions.iter().position(|f| &*f.name == function).unwrap();
        let mut result = None;
        visit::walk_body(m.functions[f].body.as_ref().unwrap(), &mut |e| {
            let (callee, args) = match &e.kind {
                ExprKind::Call { callee, args } => (context.callee(callee, f as u32), args),
                ExprKind::New { ty, args } => (Callee::Constructor(ty.clone()), args),
                _ => return,
            };
            let text = format!("{callee:?}");
            if result.is_none() && text.contains(call) {
                result = Some(index.resolve_call(
                    FunctionKey { file: file_id as u32, function: f as u32 },
                    &callee,
                    args.len(),
                ));
            }
        });
        let render = |k: &FunctionKey| format!("{}:{}", self.0[k.file as usize].0, index.function(*k).name);
        result.unwrap_or_else(|| panic!("no call {call}")).iter().map(render).collect()
    }
}

#[test]
fn resolves_java_calls_across_packages_and_overrides() {
    let p = Project::new(&[
        (
            "src/a/Main.java",
            "package a; import b.Repo; class Main { Repo repo; void f(Repo r) { r.find(1); helper(2); new Repo(3); } void helper(int x) {} }",
        ),
        (
            "src/b/Repo.java",
            "package b; public class Repo { Repo(int a) {} void find(int id) {} void find(int id, int n) {} }",
        ),
        ("src/b/SqlRepo.java", "package b; class SqlRepo extends Repo { void find(int id) {} }"),
        ("src/c/Repo.java", "package c; class Repo { void find(int id) {} }"),
    ]);
    assert_eq!(p.targets("src/a/Main.java", "f", "find"), ["src/b/Repo.java:find", "src/b/SqlRepo.java:find"]);
    assert_eq!(p.targets("src/a/Main.java", "f", "helper"), ["src/a/Main.java:helper"]);
    assert_eq!(p.targets("src/a/Main.java", "f", "Constructor"), ["src/b/Repo.java:Repo"]);
}

#[test]
fn resolves_python_modules_and_classes() {
    let p = Project::new(&[
        (
            "app/main.py",
            "from . import db\nfrom app.util import clean as c\nfrom .models import User\ndef f(x):\n    db.query(x)\n    c(x)\n    u = User(x)\n    u.save()\n",
        ),
        ("app/db.py", "def query(q):\n    pass\n"),
        ("app/util.py", "def clean(v):\n    pass\n"),
        (
            "app/models.py",
            "class Base:\n    def save(self):\n        pass\nclass User(Base):\n    def __init__(self, n):\n        pass\n",
        ),
    ]);
    assert_eq!(p.targets("app/main.py", "f", "query"), ["app/db.py:query"]);
    assert_eq!(p.targets("app/main.py", "f", "clean"), ["app/util.py:clean"]);
    assert_eq!(p.targets("app/main.py", "f", "User"), ["app/models.py:__init__"]);
    assert_eq!(p.targets("app/main.py", "f", "save"), ["app/models.py:save"]);
}

#[test]
fn resolves_javascript_typescript_go_and_rust_calls() {
    let p = Project::new(&[
        (
            "web/a.js",
            "const db = require('./lib/db'); import { run } from './run.js'; function f(x) { db.query(x); run(x); }",
        ),
        ("web/lib/db.ts", "export const query = (q: string) => q;"),
        ("web/run.ts", "export function run(x: string) {}"),
        ("cmd/main.go", "package main\nimport \"example.com/app/store\"\nfunc f() { store.Get(1); local() }\n"),
        ("cmd/other.go", "package main\nfunc local() {}\n"),
        ("store/store.go", "package store\nfunc Get(id int) {}\n"),
        ("src/lib.rs", "mod db; use db::save as store; use crate::db::load; fn f() { load(1); db::save(2); }"),
        ("src/db.rs", "pub fn load(a: i32) {} pub fn save(a: i32) {}"),
        ("src/net.rs", "use my_store::{open, keys::list}; fn f() { open(1); list(); my_store::keys::drop_all(); }"),
        ("crates/store/src/lib.rs", "pub mod keys; mod files; pub use files::open;"),
        ("crates/store/src/files.rs", "pub fn open(a: i32) {}"),
        ("crates/store/src/keys.rs", "pub fn list() {} pub fn drop_all() {}"),
    ]);
    assert_eq!(p.targets("web/a.js", "f", "query"), ["web/lib/db.ts:query"]);
    assert_eq!(p.targets("web/a.js", "f", "run"), ["web/run.ts:run"]);
    assert_eq!(p.targets("cmd/main.go", "f", "Get"), ["store/store.go:Get"]);
    assert_eq!(p.targets("cmd/main.go", "f", "local"), ["cmd/other.go:local"]);
    assert_eq!(p.targets("src/lib.rs", "f", "load"), ["src/db.rs:load"]);
    assert_eq!(p.targets("src/lib.rs", "f", "save"), ["src/db.rs:save"]);
    assert_eq!(p.targets("src/net.rs", "f", "open"), ["crates/store/src/files.rs:open"]);
    assert_eq!(p.targets("src/net.rs", "f", "list"), ["crates/store/src/keys.rs:list"]);
    assert_eq!(p.targets("src/net.rs", "f", "drop_all"), ["crates/store/src/keys.rs:drop_all"]);
}

#[test]
fn finds_cycles_but_ignores_deferred_imports() {
    let p = Project::new(&[
        ("a.py", "import b\nimport requests\n"),
        ("b.py", "import c\n"),
        ("c.py", "import a\n"),
        ("d.py", "import e\n"),
        ("e.py", "def f():\n    import d\n"),
    ]);
    let graph = p.index().dependency_graph();
    assert_eq!(graph.cycles, [["a.py", "b.py", "c.py"]]);
    assert_eq!(graph.external.iter().map(|e| e.name.as_str()).collect::<Vec<_>>(), ["requests"]);
    assert!(graph.edges.iter().any(|e| e.from == "e.py" && e.deferred));
}

#[test]
fn java_dependencies_are_grouped_by_package() {
    let p = Project::new(&[
        ("x/A.java", "package x; import y.B; class A { B b; }"),
        ("x/A2.java", "package x; import y.*; class A2 { B b; }"),
        ("y/B.java", "package y; import x.A; class B { A a; }"),
    ]);
    let graph = p.index().dependency_graph();
    assert_eq!(graph.cycles, [["x", "y"]]);
    let edge = graph.edges.iter().find(|e| e.from == "x").unwrap();
    assert_eq!((edge.to.as_str(), edge.weight), ("y", 2));
}

#[test]
fn includes_resolve_relative_to_the_file_then_by_suffix() {
    let p = Project::new(&[
        (
            "src/a.c",
            "#include \"a.h\"\n#include \"net/sock.h\"\n#include <stdio.h>\nint main(void) { return open_sock(1); }",
        ),
        ("src/a.h", ""),
        ("include/net/sock.h", "int open_sock(int p);"),
        ("src/net/sock.c", "int open_sock(int p) { return p; }"),
    ]);
    let index = p.index();
    let graph = index.dependency_graph();
    let edges: Vec<_> = graph.edges.iter().map(|e| (e.from.as_str(), e.to.as_str())).collect();
    assert_eq!(edges, [("src/a.c", "include/net/sock.h"), ("src/a.c", "src/a.h")]);
    assert_eq!(p.targets("src/a.c", "main", "open_sock"), ["src/net/sock.c:open_sock"]);
}
