//! End-to-end tests of the pipeline on small projects.

use codeforge_analyzer::{DiagnosticKind, Options, Phase, Rating, Report, analyze_path, analyze_sources};
use codeforge_core::{Assessment, Confidence, Config, Finding, Language, Severity};
use codeforge_rules::RuleSet;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

struct Project(PathBuf);

impl Project {
    fn new(name: &str, files: &[(&str, &str)]) -> Project {
        let root = std::env::temp_dir().join(format!("codeforge-analysis-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let project = Project(root);
        files.iter().for_each(|(path, text)| project.write(path, text));
        project
    }

    fn write(&self, path: &str, text: &str) {
        let path = self.0.join(path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }

    fn scan(&self, config: &Config, options: &Options) -> Report {
        analyze_path(&self.0, config, &RuleSet::load(config).unwrap(), options).unwrap()
    }
}

impl Drop for Project {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn analyze(files: &[(&str, &str)], config: &Config) -> Report {
    let sources =
        files.iter().map(|(p, t)| (p.to_string(), Language::from_path(Path::new(p)).unwrap(), t.to_string())).collect();
    analyze_sources(sources, config, &RuleSet::load(config).unwrap()).unwrap()
}

fn of<'r>(report: &'r Report, rule: &str) -> Vec<&'r Finding> {
    report.findings.iter().filter(|f| f.rule_id == rule).collect()
}

/// Everything that must not depend on timing.
fn comparable(report: &Report) -> String {
    let mut report = report.clone();
    report.analysis.started_at = String::new();
    report.analysis.duration_ms = 0;
    report.analysis.files_cached = 0;
    serde_json::to_string(&report).unwrap()
}

const CONTROLLER: &str = "class UserController {\n  private final UserRepository repo = new UserRepository();\n  @GetMapping(\"/u\")\n  String find(@RequestParam String name) {\n    return repo.byName(name);\n  }\n}\n";
const REPOSITORY: &str = "class UserRepository {\n  String byName(String name) {\n    String sql = \"SELECT * FROM users WHERE name = '\" + name + \"'\";\n    return jdbcTemplate.queryForObject(sql, String.class);\n  }\n}\n";

#[test]
fn traces_untrusted_data_across_files() {
    let report =
        analyze(&[("a/UserController.java", CONTROLLER), ("a/UserRepository.java", REPOSITORY)], &Config::default());
    let found = of(&report, "CF-S0101");
    assert_eq!(found.len(), 1, "{:#?}", report.findings);
    let finding = found[0];
    assert_eq!((finding.location.path.as_str(), finding.location.start_line), ("a/UserRepository.java", 4));
    assert_eq!((finding.severity, finding.assessment), (Severity::Critical, Assessment::Confirmed));
    assert_eq!(finding.evidence.first().unwrap().location.path, "a/UserController.java");
    assert_eq!(finding.evidence.first().unwrap().location.start_line, 4);
    assert!(finding.evidence.iter().any(|e| e.location.start_line == 5 && e.code == "return repo.byName(name);"));
    // The general warning about assembled SQL would repeat it.
    assert!(of(&report, "CF-S0110").is_empty());
    assert_eq!(report.ratings.security, Some(Rating::E));
    assert!(!report.gate.passed);
}

#[test]
fn local_input_is_rated_lower_than_remote_input() {
    let report = analyze(&[("a.py", "import os, sys\nos.system('ls ' + sys.argv[1])\n")], &Config::default());
    let finding = of(&report, "CF-S0102")[0];
    assert_eq!(finding.severity, Severity::High);
}

#[test]
fn reports_cycles_duplicates_and_size_limits() {
    let block: String = (0..14)
        .map(|i| format!("    total_{i} = compute(value_{i}, other_{i}) + offset_{i}\n    store.save(total_{i})\n"))
        .collect();
    let a = format!("import b\n\ndef one(store):\n{block}");
    let b = format!("import a\n\ndef two(store):\n    prepare()\n{block}");
    let deep = "def f(a, b, c, d, e, g, h, i):\n    if a:\n        if b:\n            if c:\n                if d:\n                    if e:\n                        if g:\n                            return 1\n";
    let mut config = Config::default();
    config.thresholds.cyclomatic_complexity = 5;
    config.thresholds.function_lines = 25;
    config.thresholds.file_lines = 30;
    let report = analyze(&[("a.py", &a), ("b.py", &b), ("deep.py", deep)], &config);
    let cycle = of(&report, "CF-M0501");
    assert_eq!(cycle.len(), 1);
    assert!(cycle[0].message.contains("a.py -> b.py -> a.py"), "{}", cycle[0].message);
    let duplicate = of(&report, "CF-M0401");
    assert_eq!(duplicate.len(), 1);
    assert_eq!(
        (duplicate[0].location.path.as_str(), duplicate[0].location.start_line, duplicate[0].location.end_line),
        ("b.py", 5, 32)
    );
    assert!(duplicate[0].message.contains("28 lines") && duplicate[0].message.contains("`a.py`, line 4"));
    assert_eq!(report.summary.duplicated_lines, 56);
    assert_eq!(of(&report, "CF-M0303").len(), 2);
    assert_eq!(of(&report, "CF-M0306").len(), 1);
    for rule in ["CF-M0301", "CF-M0302", "CF-M0304", "CF-M0305"] {
        assert_eq!(of(&report, rule).len(), 1, "{rule}");
        assert_eq!(of(&report, rule)[0].location.path, "deep.py");
    }
    assert_eq!(report.complex_functions[0].name, "f");
}

#[test]
fn large_types_are_reported() {
    let methods: String = (0..45).map(|i| format!("  public void m{i}() {{ }}\n")).collect();
    let report = analyze(&[("A.java", &format!("class A {{\n{methods}}}\n"))], &Config::default());
    assert!(of(&report, "CF-M0307")[0].message.contains("45 methods (limit 40)"));
}

#[test]
fn suppressions_need_a_reason_and_stay_visible() {
    let source = "import hashlib\nhashlib.md5(b'a')  # codeforge:ignore CF-S0401 -- cache key only\nhashlib.md5(b'b')  # codeforge:ignore CF-S0401\nhashlib.md5(b'c')\n# codeforge:ignore CF-NOPE -- typo\n";
    let mut config = Config::default();
    let report = analyze(&[("a.py", source), ("tests/b.py", "import hashlib\nhashlib.md5(b'c')\n")], &config);
    let states: Vec<bool> = of(&report, "CF-S0401").iter().map(|f| f.is_open()).collect();
    assert_eq!(states, [false, true, true, true]);
    assert_eq!(of(&report, "CF-S0401")[0].suppression.as_ref().unwrap().reason, "cache key only");
    assert_eq!(report.summary.suppressed, 1);
    let warnings: Vec<_> = report.diagnostics.iter().map(|d| (d.line, d.kind)).collect();
    assert_eq!(warnings, [(Some(3), DiagnosticKind::Warning), (Some(5), DiagnosticKind::Warning)]);

    config = Config::from_toml(
        "[[rules.exclude]]\nrule = \"CF-S0401\"\npaths = [\"tests/**\"]\nreason = \"fixtures\"\n",
        Path::new("c.toml"),
    )
    .unwrap();
    let report = analyze(&[("a.py", source), ("tests/b.py", "import hashlib\nhashlib.md5(b'c')\n")], &config);
    let excluded = of(&report, "CF-S0401").into_iter().find(|f| f.location.path == "tests/b.py").unwrap();
    assert_eq!(excluded.suppression.as_ref().unwrap().kind, "config");
}

#[test]
fn secrets_never_reach_the_report() {
    // codeforge:ignore CF-S0502 -- invented credentials, the input of this test
    let source = "password = 'Tr0ub4dor&3xyz'\nclient.login('admin', 'Tr0ub4dor&3xyz')\nkey = 'AKIAIOSFODNN7ABCDEFG'\nurl = 'postgres://app:hunter2hunter@db/app'\n";
    let report = analyze(&[("a.py", source)], &Config::default());
    assert_eq!(
        (of(&report, "CF-S0501").len(), of(&report, "CF-S0502").len(), of(&report, "CF-S0504").len()),
        (1, 1, 1)
    );
    let json = serde_json::to_string(&report).unwrap();
    for secret in ["Tr0ub4dor", "AKIAIOSFODNN7", "hunter2"] {
        assert!(!json.contains(secret), "{secret} leaked");
    }
}

#[test]
fn fingerprints_survive_edits_elsewhere() {
    let before = analyze(&[("a.py", "import hashlib\nhashlib.md5(b'a')\nhashlib.md5(b'a')\n")], &Config::default());
    let after = analyze(
        &[("a.py", "import hashlib\n\n# new comment\nx = 1\n    \nhashlib.md5(b'a')\nhashlib.md5(b'a')\n")],
        &Config::default(),
    );
    let prints = |r: &Report| of(r, "CF-S0401").iter().map(|f| f.fingerprint.clone()).collect::<Vec<_>>();
    assert_eq!(prints(&before), prints(&after));
    assert_ne!(prints(&before)[0], prints(&before)[1]);
}

#[test]
fn baseline_separates_new_fixed_and_unchanged() {
    let project = Project::new("baseline", &[("a.py", "import hashlib\nhashlib.md5(b'a')\nhashlib.sha1(b'b')\n")]);
    let mut config = Config::default();
    config.gate.fail_on = Some(Severity::Medium);
    config.gate.new_findings_only = true;
    let before = project.scan(&config, &Options::default());
    assert!(!before.gate.passed, "without a baseline all findings count");
    let same = project.scan(&config, &Options { baseline: Some(&before), ..Default::default() });
    assert!(same.gate.passed);
    project.write("a.py", "import hashlib\nhashlib.md5(b'a')\n");
    project.write("b.py", "import pickle\npickle.loads(x)\n");
    let after = project.scan(&config, &Options { baseline: Some(&before), ..Default::default() });
    let comparison = after.comparison.as_ref().unwrap();
    assert_eq!((comparison.new.len(), comparison.fixed.len(), comparison.unchanged), (1, 1, 1));
    assert_eq!(comparison.fixed[0].rule_id, "CF-S0401");
    assert!(!after.gate.passed);
}

#[test]
fn cache_changes_speed_but_never_results() {
    let project = Project::new(
        "cache",
        &[("a/UserController.java", CONTROLLER), ("a/UserRepository.java", REPOSITORY), ("b.py", "import os\n")],
    );
    let config = Config::default();
    let options = Options { cache: Some(project.0.join(".codeforge")), ..Default::default() };
    let cold = project.scan(&config, &options);
    let warm = project.scan(&config, &options);
    assert_eq!((cold.analysis.files_cached, warm.analysis.files_cached), (0, 3));
    assert_eq!(comparable(&cold), comparable(&warm));
    assert_eq!(comparable(&warm), comparable(&project.scan(&config, &Options::default())));

    // A changed caller changes findings in the unchanged, cached file.
    project.write("a/UserController.java", &CONTROLLER.replace("byName(name)", "byName(\"fixed\")"));
    let changed = project.scan(&config, &options);
    assert_eq!(changed.analysis.files_cached, 2);
    assert!(of(&changed, "CF-S0101").is_empty());

    let mut stricter = config.clone();
    stricter.thresholds.parameters = 3;
    assert_eq!(project.scan(&stricter, &options).analysis.files_cached, 0, "settings are part of the key");
}

#[test]
fn results_do_not_depend_on_the_number_of_threads() {
    let files: Vec<(String, String)> = (0..40)
        .map(|i| (format!("m{i}.py"), format!("import m{}\nimport os\nos.system('x' + input())\n", (i + 1) % 40)))
        .collect();
    let files: Vec<(&str, &str)> = files.iter().map(|(a, b)| (a.as_str(), b.as_str())).collect();
    let run = |threads| {
        let mut config = Config::default();
        config.analysis.threads = threads;
        comparable(&analyze(&files, &config))
    };
    assert_eq!(run(1), run(8));
}

#[test]
fn problems_are_reported_instead_of_hidden() {
    let project = Project::new(
        "problems",
        &[("broken.java", "class A { void f( { int x = ; } }"), ("ok.py", "x = 1\n"), ("package.json", "{ not json")],
    );
    std::fs::write(project.0.join("latin.py"), b"# caf\xe9\nx = 1\n").unwrap();
    std::fs::write(project.0.join("binary.c"), b"\0\x01\x02").unwrap();
    project.write("gen.go", "// Code generated by protoc. DO NOT EDIT.\npackage p\n");
    let report = project.scan(&Config::default(), &Options::default());
    let kind = |path: &str| report.diagnostics.iter().find(|d| d.path == path).map(|d| d.kind);
    assert_eq!(kind("broken.java"), Some(DiagnosticKind::SyntaxError));
    assert_eq!(kind("latin.py"), Some(DiagnosticKind::Warning));
    assert_eq!(kind("binary.c"), Some(DiagnosticKind::Skipped));
    assert_eq!(kind("gen.go"), Some(DiagnosticKind::Skipped));
    assert_eq!(kind("package.json"), Some(DiagnosticKind::Skipped));
    assert_eq!(kind("ok.py"), None);
    assert_eq!(report.analysis.files_analyzed, 3);
    assert!(
        analyze_path(Path::new("does/not/exist"), &Config::default(), &RuleSet::builtin(), &Options::default())
            .is_err()
    );
}

#[test]
fn deeply_nested_code_does_not_overflow_the_stack() {
    let nested = format!("x = {}1{}\n", "(".repeat(5000), ")".repeat(5000));
    let chain = format!("y = {}\n", vec!["a"; 5000].join(" + "));
    let report = analyze(
        &[("a.py", &nested), ("b.py", &chain), ("c.js", &format!("f({}1{});", "[".repeat(3000), "]".repeat(3000)))],
        &Config::default(),
    );
    assert_eq!(report.analysis.files_failed, 0, "{:?}", report.diagnostics);
}

#[test]
fn limits_stop_projects_that_are_too_large_or_too_slow() {
    let directory = std::env::temp_dir().join(format!("codeforge-limits-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    for name in ["a.py", "b.py"] {
        std::fs::write(directory.join(name), "x = 1\n".repeat(100_000)).unwrap();
    }
    let run = |options: Options| {
        let result = analyze_path(&directory, &Config::default(), &RuleSet::builtin(), &options);
        result.map(|_| ()).map_err(|e| e.to_string())
    };
    let large = run(Options { max_source_mb: Some(1), ..Default::default() });
    let slow = run(Options { deadline: Some(std::time::Instant::now()), ..Default::default() });
    std::fs::remove_dir_all(&directory).unwrap();
    assert!(large.unwrap_err().contains("more than 1 MB"));
    assert!(slow.unwrap_err().contains("longer than allowed"));
}

#[test]
fn progress_reaches_every_file() {
    let project = Project::new("progress", &[("a.py", "x = 1\n"), ("b.py", "y = 1\n")]);
    let seen = Mutex::new(Vec::new());
    let progress = |phase: Phase| seen.lock().unwrap().push(phase);
    project.scan(&Config::default(), &Options { progress: Some(&progress), ..Default::default() });
    let seen = seen.into_inner().unwrap();
    assert!(seen.contains(&Phase::Analyzing { done: 2, total: 2 }));
    assert_eq!(seen.last(), Some(&Phase::Finishing));
}

#[test]
fn statistics_add_up() {
    let report = analyze(
        &[
            ("a.py", "# note\n\ndef f(a):\n    if a:\n        return 1\n    return 2\n"),
            ("b.lua", "local x = 1\nprint(x)\n"),
        ],
        &Config::default(),
    );
    let s = &report.summary;
    assert_eq!((s.files, s.lines, s.code_lines, s.comment_lines, s.functions), (2, 8, 6, 1, 1));
    assert_eq!((s.complexity.cyclomatic_total, s.complexity.cyclomatic_max), (2, 2));
    assert_eq!(s.complexity.distribution.iter().map(|b| b.functions).sum::<u32>(), 1);
    assert_eq!(report.project.languages.len(), 2);
    assert_eq!(s.findings as usize, report.findings.len());
    assert_eq!(report.ratings.maintainability, Some(Rating::A));
    assert!(report.gate.passed);
}

/// Code that looked suspicious to earlier versions of the engine but is fine.
#[test]
fn known_false_positives_stay_away() {
    let files = [
        // A cache shared by all callers does not connect them.
        (
            "cache.py",
            "import sys\n_cache = {}\ndef get(key):\n    if key in _cache:\n        return _cache[key]\n    _cache[key] = key\n    return key\nget(sys.argv[1])\n",
        ),
        ("user.py", "from cache import get\neval(get('1 + 1'))\n"),
        (
            "suppressed.py",
            "from contextlib import suppress\ndef f(p):\n    with suppress(OSError):\n        return p.read()\n    return None\n",
        ),
        ("member.py", "def f(d):\n    return None in d\n"),
        (
            "rebind.py",
            "def pager(t):\n    global pager\n    pager = pick()\n    pager(t)\n\nclass K:\n    dict = dict\n",
        ),
        (
            "stdin.py",
            "import sys\ndef f(p):\n    h = sys.stdin if p == '-' else None\n    if h is None:\n        h = open(p)\n    data = h.read()\n    if h is not sys.stdin:\n        h.close()\n    return data\n",
        ),
        ("generator.py", "def f():\n    while False:\n        yield None\n"),
        ("content.py", "import sys\ndef f():\n    with open(sys.argv[1]) as h:\n        exec(h.read())\n"),
        ("facade.py", "from impl import helper\n"),
        ("impl.py", "def helper():\n    return 1\n"),
        ("consumer.py", "from facade import helper\nprint(helper())\n"),
        ("pkg/__init__.py", ""),
        ("pkg/logging.py", "import pkg.other\n"),
        ("pkg/other.py", "import logging\nprint(logging)\n"),
        (
            "lambda.js",
            "import { check } from './lib.js';\nfunction refine(f) {\n  return check(f);\n}\nexport function init(inst) {\n  inst.refine = (f) => inst.add(refine(f));\n}\n",
        ),
        (
            "lib.js",
            "export function check(f) {\n  return f === f && f instanceof Function;\n}\nexport async function g(s) {\n  s = await s;\n  return fetch(s, { credentials: 'same-origin' });\n}\n",
        ),
        ("stub.mjs", "throw new Error('import a submodule');\nexport {};\n"),
        ("page.js", "export const load = () => fetch(location.href);\n"),
        ("run.js", "const { spawn } = require('child_process');\nspawn(process.env.EDITOR, ['a']);\n"),
        ("bundle.min.js", "var a=1;a=a;"),
        (
            "a.rs",
            "use std::path::Path;\nfn read(path: &Path) -> Vec<u8> {\n    std::fs::read(path).unwrap()\n}\nfn f(items: &[u32]) -> u32 {\n    let mut last = 0;\n    'outer: loop {\n        for i in items {\n            last = *i;\n            break 'outer;\n        }\n    }\n    let v = 'a: {\n        if last > 1 {\n            break 'a 1;\n        }\n        2\n    };\n    spawn(async move {\n        loop {\n            tick().await;\n        }\n    });\n    last + v\n}\nfn g() -> u32 {\n    #[cfg(unix)]\n    return 1;\n    2\n}\n",
        ),
        ("b.cpp", "struct B { int version; B(int version) : version{version} {} };\n"),
        ("A.java", "class A { void f(Connection c) { int i = 0; i = 1; use(i); } }"),
    ];
    let report = analyze(&files, &Config::default());
    let unexpected: Vec<String> = report
        .findings
        .iter()
        .map(|f| format!("{} {}:{} {}", f.rule_id, f.location.path, f.location.start_line, f.message))
        .collect();
    assert_eq!(unexpected, ["CF-M0102 pkg/logging.py:1 `pkg` is imported but not used."]);
}

/// Machine-made functions with thousands of branches used to take minutes.
#[test]
fn huge_dispatch_loops_stay_fast_and_keep_their_flows() {
    let mut code = String::from("import sys\ndef vm(code):\n    state = 0\n    r0 = sys.argv[1]\n");
    (1..60).for_each(|i| code += &format!("    r{i} = 0\n"));
    code += "    while True:\n        if state < 0:\n            break\n";
    for i in 0..600 {
        let (a, b, c) = (i % 60, (i * 7 + 1) % 60, (i * 13 + 2) % 60);
        code += &format!(
            "        elif state == {i}:\n            r{a} = op{i}(r{b}, r{c})\n            state = {}\n",
            (i * 31) % 600
        );
    }
    code += "    eval(r0)\n";
    let started = std::time::Instant::now();
    let report = analyze(&[("vm.py", &code)], &Config::default());
    assert!(started.elapsed().as_secs() < 20, "took {:?}", started.elapsed());
    assert!(report.findings.iter().any(|f| f.rule_id == "CF-S0103"));
}

#[test]
fn security_findings_in_test_code_do_not_fail_the_gate() {
    let shell = "import os\nfrom flask import request\nos.system('ls ' + request.args['d'])\n";
    let report = analyze(&[("tests/test_shell.py", shell)], &Config::default());
    let found = of(&report, "CF-S0102");
    assert_eq!((found.len(), found[0].confidence), (1, Confidence::Low));
    assert!(report.gate.passed);
    // codeforge:ignore CF-S0502 -- invented credentials, the input of this test
    let report = analyze(&[("tests/keys.py", "key = 'AKIAIOSFODNN7ABCDEFG'\n")], &Config::default());
    assert!(!report.gate.passed);
    assert!(!analyze(&[("app/shell.py", shell)], &Config::default()).gate.passed);
}
