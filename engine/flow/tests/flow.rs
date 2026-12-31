use codeforge_core::{Language, Name};
use codeforge_flow::interproc::Propagation;
use codeforge_flow::taint::*;
use codeforge_flow::*;
use codeforge_ir::*;
use codeforge_semantic::*;

fn module(language: Language, source: &str) -> Module {
    let mut m = codeforge_languages::lower(language, &codeforge_languages::parse(language, "t", source), source);
    assert!(m.syntax_errors.is_empty(), "fixture has syntax errors");
    resolve(&mut m);
    m
}

fn cfg<'m>(m: &'m Module, function: &str) -> (u32, Cfg<'m>) {
    let id = m.functions.iter().position(|f| &*f.name == function).expect("function");
    (id as u32, Cfg::build(m.functions[id].body.as_ref().unwrap(), m.language))
}

fn unreachable(language: Language, source: &str) -> Vec<String> {
    let m = module(language, source);
    let (_, cfg) = cfg(&m, "f");
    cfg.unreachable_code().into_iter().map(|s| s.text(source).to_string()).collect()
}

fn dead(language: Language, source: &str) -> Vec<String> {
    let m = module(language, source);
    let (_, cfg) = cfg(&m, "f");
    let line = |offset: u32| source[..offset as usize].matches('\n').count() + 1;
    liveness::dead_stores(&cfg, &m)
        .iter()
        .map(|d| format!("{}@{}", m.variables[d.var as usize].name, line(d.span.start)))
        .collect()
}

#[test]
fn code_after_jumps_is_unreachable_once_per_region() {
    let found = unreachable(
        Language::Java,
        "class A { int f(boolean b) { while (true) { if (b) return 1; a(); continue; } } }",
    );
    assert!(found.is_empty());
    let found = unreachable(Language::JavaScript, "function f(b) { if (b) { return 1; } else { throw b; } x(); y(); }");
    assert_eq!(found, ["x()"]);
    let found = unreachable(Language::Python, "def f():\n    for i in x:\n        break\n        a()\n    b()\n");
    assert_eq!(found, ["a()"]);
}

#[test]
fn reachable_code_is_not_reported() {
    for (language, source) in [
        (Language::Java, "class A { int f(int a) { switch (a) { case 1: return 1; default: break; } return 2; } }"),
        (
            Language::Java,
            "class A { int f() { try { return g(); } catch (E e) { log(e); } finally { h(); } return 0; } }",
        ),
        (Language::Java, "class A { int f() { System.exit(1); return 0; } }"),
        (Language::C, "int f(int a) { if (a) goto out; return 1; out: return 2; }"),
        (Language::Go, "package p\nfunc f() { for { select { case <-a: return; default: b() } } }"),
        (Language::Rust, "fn f(a: i32) -> i32 { loop { if a > 1 { break; } } match a { 1 => return 2, _ => 3 } }"),
        (Language::Kotlin, "fun f(a: Int): Int {\n  val x = if (a > 1) 1 else return 2\n  return x\n}\n"),
        (
            Language::Python,
            "def f():\n    while True:\n        try:\n            a()\n        except E:\n            break\n    b()\n",
        ),
        (
            Language::JavaScript,
            "function f(a) { outer: for (const x of a) { for (const y of x) { if (y) continue outer; break outer; } } g(); }",
        ),
        (Language::CSharp, "class A { int f(int a) { var z = a switch { 1 => 2, _ => throw new E() }; return z; } }"),
    ] {
        let found = unreachable(language, source);
        assert!(found.is_empty(), "{language}: {found:?}\n{source}");
    }
}

#[test]
fn dead_stores_respect_loops_branches_and_exceptions() {
    assert_eq!(dead(Language::JavaScript, "function f(a) {\n let x = a();\n x = 2;\n return x; }"), ["x@2"]);
    assert_eq!(dead(Language::Python, "def f(a):\n    x = 1\n    if a:\n        x = 2\n    return x\n"), [""; 0]);
    assert_eq!(dead(Language::Python, "def f(a):\n    x = 0\n    for i in a:\n        g(x)\n        x = i\n"), [""; 0]);
    assert_eq!(
        dead(
            Language::Java,
            "class A { int f() {\n int x = 1;\n try {\n x = g();\n x = h();\n } catch (E e) { use(x); }\n return 0; } }"
        ),
        [""; 0]
    );
    assert_eq!(dead(Language::Java, "class A { int f() {\n int x = g();\n return h(x);\n } }"), [""; 0]);
    assert_eq!(
        dead(Language::JavaScript, "function f(a) {\n let x = 1;\n const g = () => x;\n x = 2;\n return g; }"),
        [""; 0]
    );
}

/// Minimal model: `source()` yields taint, `sink(x)` consumes it, `clean(x)` sanitises.
struct Model;

impl TaintModel for Model {
    fn call_source(&self, call: &CallView) -> Option<SourceHit> {
        let hit = |arguments| Some(SourceHit { kind: SourceKind::Remote, label: "source".into(), arguments });
        match call.raw.rsplit('.').next()? {
            "source" => hit(vec![]),
            "fill" => hit(vec![0]),
            _ => None,
        }
    }
    fn value_source(&self, raw: &str, _: &str) -> Option<(SourceKind, Name)> {
        (raw == "req.query" || raw.starts_with("req.query.")).then(|| (SourceKind::Remote, "query".into()))
    }
    fn parameter_source(&self, _: &Function, param: &Param) -> Option<(SourceKind, Name)> {
        param.annotations.iter().any(|a| &*a.name == "RequestParam").then(|| (SourceKind::Remote, "param".into()))
    }
    fn call_sinks(&self, call: &CallView) -> Vec<SinkHit> {
        let is_sink = call.raw.rsplit('.').next() == Some("sink");
        let hit = SinkHit { rule: 0, arguments: vec![0], names: vec![], receiver: false };
        if is_sink { vec![hit] } else { vec![] }
    }
    fn assignment_sinks(&self, raw: &str, _: &str) -> Vec<u16> {
        if raw.ends_with(".innerHTML") { vec![1] } else { vec![] }
    }
    fn sanitizer(&self, call: &CallView) -> RuleMask {
        match call.raw.rsplit('.').next() {
            Some("clean") => SAFE_FOR_ALL,
            Some("cleanHtml") => 1 << 1,
            _ => 0,
        }
    }
}

/// Source line to sink line of every path; files are numbered when there is more than one.
fn flows(files: &[(&str, &str)]) -> Vec<String> {
    let modules: Vec<Module> = files
        .iter()
        .map(|(path, source)| module(Language::from_path(std::path::Path::new(path)).unwrap(), source))
        .collect();
    let facts: Vec<Vec<FunctionFacts>> = modules
        .iter()
        .map(|m| {
            let context = Context::new(m);
            let analyze = |(id, f): (usize, &Function)| match &f.body {
                Some(body) => taint::analyze(&Cfg::build(body, m.language), &context, &Model, id as u32),
                None => FunctionFacts::default(),
            };
            m.functions.iter().enumerate().map(analyze).collect()
        })
        .collect();
    let symbols: Vec<FileSymbols> = modules.iter().map(|m| file_symbols(m, std::iter::empty())).collect();
    let units = files.iter().zip(&symbols).map(|((path, _), symbols)| SourceUnit { path, symbols }).collect();
    let index = ProjectIndex::new(units, vec![]);
    let slices: Vec<&[FunctionFacts]> = facts.iter().map(Vec::as_slice).collect();
    let line = |file: u32, offset: u32| files[file as usize].1[..offset as usize].matches('\n').count() + 1;
    let place = |file: u32, offset: u32| match files.len() {
        1 => format!("{}", line(file, offset)),
        _ => format!("{file}:{}", line(file, offset)),
    };
    let paths = Propagation::new(&index, &slices).paths();
    paths
        .iter()
        .map(|p| format!("{}->{}", place(p.source_file, p.source.span.start), place(p.sink_file, p.sink_span.start)))
        .collect()
}

fn js(source: &str) -> Vec<String> {
    flows(&[("a.js", source)])
}

#[test]
fn taint_follows_assignments_and_string_building() {
    assert_eq!(js("function f() {\nconst a = source();\nlet b = 'x' + a;\nsink(`q ${b}`);\n}"), ["2->4"]);
    assert_eq!(js("function f() {\nlet a = source();\na = 'ok';\nsink(a);\n}"), [""; 0]);
    assert_eq!(js("function f(c) {\nlet a = 'ok';\nif (c) a = source();\nsink(a);\n}"), ["3->4"]);
    assert_eq!(js("function f() {\nconst parts = [];\nparts.push(source());\nsink(parts.join(','));\n}"), ["3->4"]);
}

#[test]
fn taint_distinguishes_members_of_an_object() {
    let source =
        "function f() {\nconst o = {};\no.bad = source();\no.good = 1;\nsink(o.good);\nsink(o.bad);\nsink(o);\n}";
    assert_eq!(js(source), ["3->6", "3->7"]);
}

#[test]
fn sanitizers_and_validation_stop_taint() {
    assert_eq!(js("function f() {\nsink(clean(source()));\nsink(parseInt(source()));\n}"), [""; 0]);
    assert_eq!(js("function f() {\nconst a = source();\nif (!ALLOWED.includes(a)) return;\nsink(a);\n}"), [""; 0]);
    assert_eq!(js("function f() {\nconst a = source();\nif (a === 'x') { sink(a); } else {\nsink(a); }\n}"), ["2->4"]);
    // A sanitizer for another rule does not help.
    assert_eq!(js("function f(e) {\nconst a = cleanHtml(source());\ne.innerHTML = a;\nsink(a);\n}"), ["2->4"]);
    // Sanitised on one path only.
    assert_eq!(js("function f(c) {\nlet a = source();\nif (c) a = clean(a);\nsink(a);\n}"), ["2->4"]);
}

#[test]
fn taint_crosses_function_calls_context_sensitively() {
    let source = "function id(x) { return x; }\nfunction run(q) {\nsink(q); }\nfunction f() {\nrun(id(source()));\nsink(id('ok'));\n}";
    assert_eq!(js(source), ["5->3"]);
}

#[test]
fn taint_passes_through_returns_fields_and_closures() {
    assert_eq!(js("function get() {\nreturn source(); }\nfunction f() {\nsink(get()); }"), ["2->4"]);
    let java = "class A { String name;\n void set() { this.name = source(); }\n void use() {\n sink(name); } }";
    assert_eq!(flows(&[("A.java", java)]), ["2->4"]);
    assert_eq!(js("function f(list) {\nconst a = source();\nlist.forEach(() => {\nsink(a); });\n}"), ["2->4"]);
    assert_eq!(js("function f() {\nsource().map(x => {\nsink(x); });\n}"), ["2->3"]);
}

#[test]
fn member_and_parameter_sources() {
    assert_eq!(
        js("app.get('/', (req, res) => {\nconst { id } = req.query;\nsink(id);\nsink(req.query.name);\n});"),
        ["2->3", "4->4"]
    );
    let java = "class A { void f(@RequestParam String a, @RequestParam int b, String c) {\n sink(a);\n sink(b);\n sink(c); } }";
    assert_eq!(flows(&[("A.java", java)]), ["1->2"]);
}

#[test]
fn output_arguments_become_tainted() {
    let c = "void f(void) {\n char buf[10], out[20];\n fill(buf, 10);\n strcpy(out, buf);\n sink(out);\n}";
    assert_eq!(flows(&[("a.c", c)]), ["3->5"]);
}

#[test]
fn taint_crosses_files_and_recursion_terminates() {
    let files = [
        ("app/view.py", "from app.db import run\n\ndef f():\n    run(source())\n"),
        (
            "app/db.py",
            "def run(q, n=0):\n    if n < 3:\n        run(q, n + 1)\n    execute(q)\n\ndef execute(q):\n    sink('a' + q)\n",
        ),
    ];
    assert_eq!(flows(&files), ["0:4->1:7"]);
}

#[test]
fn block_expressions_carry_values() {
    let rust = "fn f(c: bool) {\n let a = if c { source() } else { String::new() };\n sink(a);\n}";
    assert_eq!(flows(&[("a.rs", rust)]), ["2->3"]);
    let kotlin = "fun f(c: Int) {\n val a = when (c) {\n 1 -> source()\n else -> \"x\"\n }\n sink(\"q$a\")\n}\n";
    assert_eq!(flows(&[("a.kt", kotlin)]), ["3->6"]);
}

fn leaks(language: Language, source: &str) -> Vec<String> {
    let m = module(language, source);
    let (id, cfg) = cfg(&m, "f");
    let found = resource::leaks(&cfg, &Context::new(&m), id);
    found.iter().map(|l| format!("{}{}", m.variables[l.var as usize].name, if l.partial { "?" } else { "" })).collect()
}

#[test]
fn leaks_are_path_sensitive() {
    let none: [&str; 0] = [];
    assert_eq!(leaks(Language::Python, "def f(p):\n    h = open(p)\n    return h.read()\n"), ["h"]);
    assert_eq!(leaks(Language::Python, "def f(p):\n    h = open(p)\n    h.close()\n"), none);
    assert_eq!(leaks(Language::Python, "def f(p):\n    with open(p) as h:\n        return h.read()\n"), none);
    assert_eq!(leaks(Language::Python, "def f(p):\n    h = open(p)\n    return h\n"), none);
    assert_eq!(
        leaks(
            Language::C,
            "int f(char *p) { FILE *h = fopen(p, \"r\"); if (!h) return 1; if (bad(p)) return 2; fclose(h); return 0; }"
        ),
        ["h?"]
    );
    assert_eq!(
        leaks(
            Language::C,
            "int f(char *p) { FILE *h = fopen(p, \"r\"); if (h == NULL) return 1; fclose(h); return 0; }"
        ),
        none
    );
    assert_eq!(
        leaks(
            Language::Go,
            "package p\nimport \"os\"\nfunc f() error { h, err := os.Open(p); if err != nil { return err }; defer h.Close(); return nil }"
        ),
        none
    );
    assert_eq!(
        leaks(
            Language::Go,
            "package p\nimport \"os\"\nfunc f() error { h, err := os.Open(p); if err != nil { return err }; read(1); return nil }"
        ),
        ["h"]
    );
    assert_eq!(
        leaks(
            Language::Java,
            "class A { void f() { FileReader r = new FileReader(p); BufferedReader b = new BufferedReader(r); } }"
        ),
        none
    );
    assert_eq!(
        leaks(
            Language::Java,
            "class A { void f() { FileReader r = new FileReader(p); try { r.read(); } finally { r.close(); } } }"
        ),
        none
    );
}

#[test]
fn use_after_free_requires_all_paths() {
    let run = |source: &str| {
        let m = module(Language::C, source);
        let (_, cfg) = cfg(&m, "f");
        resource::use_after_free(&cfg, &Context::new(&m)).iter().map(|u| u.double_free).collect::<Vec<_>>()
    };
    assert_eq!(run("void f(char *p) { free(p); use(p); }"), [false]);
    assert_eq!(run("void f(char *p) { free(p); free(p); }"), [true]);
    assert_eq!(run("void f(char *p) { free(p); p = NULL; use(p); }"), [false; 0]);
    assert_eq!(run("void f(char *p, int c) { if (c) { free(p); return; } use(p); }"), [false; 0]);
    assert_eq!(run("void f(struct n *p) { while (p) { struct n *q = p->next; free(p); p = q; } }"), [false; 0]);
}
