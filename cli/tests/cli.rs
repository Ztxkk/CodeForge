//! Runs the real program and checks what scripts and CI jobs rely on.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

struct Project(PathBuf);

const VULNERABLE: &str = "import os\n\ndef ping():\n    os.system('ping ' + request.args['host'])\n";

impl Project {
    fn new(name: &str, files: &[(&str, &str)]) -> Project {
        let root = std::env::temp_dir().join(format!("codeforge-cli-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let project = Project(root);
        files.iter().for_each(|(path, text)| project.write(path, text));
        project
    }

    fn path(&self, path: &str) -> PathBuf {
        self.0.join(path)
    }

    fn write(&self, path: &str, text: &str) {
        let path = self.path(path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }

    fn run(&self, args: &[&str]) -> Output {
        run_in(&self.0, args)
    }
}

impl Drop for Project {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn run_in(directory: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_codeforge")).args(args).current_dir(directory).output().unwrap()
}

fn code(output: &Output) -> i32 {
    output.status.code().unwrap()
}

fn stdout(output: &Output) -> String {
    String::from_utf8(output.stdout.clone()).unwrap()
}

fn stderr(output: &Output) -> String {
    String::from_utf8(output.stderr.clone()).unwrap()
}

fn json(output: &Output) -> serde_json::Value {
    serde_json::from_slice(&output.stdout).unwrap_or_else(|e| panic!("{e}: {}\n{}", stdout(output), stderr(output)))
}

fn rule_ids(report: &serde_json::Value) -> Vec<&str> {
    report["findings"].as_array().unwrap().iter().map(|f| f["rule_id"].as_str().unwrap()).collect()
}

#[test]
fn exit_code_tells_whether_the_gate_passed() {
    let project = Project::new("gate", &[("app.py", VULNERABLE)]);
    let failed = project.run(&["scan"]);
    assert_eq!(code(&failed), 1, "{}", stderr(&failed));
    let text = stdout(&failed);
    assert!(text.contains("app.py") && text.contains("CF-S0102") && text.contains("Quality gate     failed"), "{text}");
    assert!(!text.contains('\x1b'), "no colours when the output is not a terminal");
    assert_eq!(code(&project.run(&["scan", "--fail-on", "none"])), 0);

    project.write("app.py", "print('hello')\n");
    let passed = project.run(&["scan"]);
    assert_eq!(code(&passed), 0);
    assert!(stdout(&passed).contains("Quality gate     passed"));
}

#[test]
fn wrong_usage_ends_with_code_2_and_a_reason() {
    let project = Project::new("usage", &[("app.py", "x = 1\n"), ("broken.toml", "[analysis]\nthread = 1\n")]);
    for (args, reason) in [
        (vec!["scan", "missing"], "missing"),
        (vec!["scan", "--format", "pdf"], "pdf"),
        (vec!["scan", "--output", "report.pdf"], "report.pdf"),
        (vec!["scan", "--language", "cobol"], "cobol"),
        (vec!["scan", "--config", "broken.toml"], "thread"),
        (vec!["scan", "--baseline", "app.py"], "not a JSON report"),
        (vec!["config", "check", "--config", "nowhere.toml"], "nowhere.toml"),
        (vec!["rules", "show", "CF-X0000"], "CF-X0000"),
        (vec!["frobnicate"], "frobnicate"),
    ] {
        let output = project.run(&args);
        assert_eq!(code(&output), 2, "{args:?}");
        assert!(stderr(&output).contains(reason), "{args:?}: {}", stderr(&output));
        assert!(output.stdout.is_empty(), "errors must not mix with the report");
    }
}

#[test]
fn every_format_is_written_and_well_formed() {
    let project = Project::new("formats", &[("app.py", VULNERABLE)]);
    let report = json(&project.run(&["scan", "--format", "json"]));
    assert_eq!(rule_ids(&report), ["CF-S0102"]);
    let finding = &report["findings"][0];
    for key in ["severity", "confidence", "assessment", "message", "remediation", "category", "fingerprint", "location"]
    {
        assert!(!finding[key].is_null(), "{key} is missing in {finding}");
    }
    let sarif = json(&project.run(&["scan", "--format", "sarif"]));
    assert_eq!((sarif["version"].as_str(), sarif["runs"][0]["results"].as_array().unwrap().len()), (Some("2.1.0"), 1));
    assert!(stdout(&project.run(&["scan", "--format", "csv"])).lines().count() == 2);
    assert!(stdout(&project.run(&["scan", "--format", "markdown"])).contains("CF-S0102"));

    let files = ["out.json", "out.sarif", "out.csv", "out.md", "out.html"];
    let mut args = vec!["scan"];
    files.iter().for_each(|f| args.extend(["--output", f]));
    assert_eq!(code(&project.run(&args)), 1);
    for file in files {
        assert!(std::fs::read_to_string(project.path(file)).unwrap().contains("app.py"), "{file}");
    }
}

#[test]
fn filters_restrict_rules_and_languages() {
    let project = Project::new(
        "filters",
        &[
            ("app.py", "import os\nimport sys\nos.system(input())\n"),
            ("A.java", "class A { void f() { int unused = 1; } }"),
        ],
    );
    let all = json(&project.run(&["scan", "--format", "json", "--no-cache"]));
    assert!(rule_ids(&all).contains(&"CF-M0102") && rule_ids(&all).contains(&"CF-M0101"));
    let security = json(&project.run(&["scan", "--format", "json", "--security"]));
    assert_eq!(rule_ids(&security), ["CF-S0102"]);
    let java = json(&project.run(&["scan", "--format", "json", "--language", "java"]));
    assert_eq!(rule_ids(&java), ["CF-M0101"]);
}

#[test]
fn a_baseline_separates_old_and_new_findings() {
    let project = Project::new("baseline", &[("app.py", VULNERABLE)]);
    project.run(&["scan", "--output", "before.json"]);
    project.write("other.py", "import pickle\npickle.loads(request.data)\n");
    let report = json(&project.run(&["scan", "--baseline", "before.json", "--format", "json"]));
    assert_eq!(report["comparison"]["new"].as_array().unwrap().len(), 1, "{}", report["comparison"]);
    assert_eq!(report["comparison"]["fixed"].as_array().unwrap().len(), 0);
}

#[test]
fn the_generated_configuration_is_valid_and_not_overwritten() {
    let project = Project::new("config", &[]);
    assert_eq!(code(&project.run(&["config", "init"])), 0);
    let check = project.run(&["config", "check"]);
    assert_eq!(code(&check), 0, "{}", stderr(&check));
    assert_eq!(code(&project.run(&["config", "init"])), 2);
    assert_eq!(code(&project.run(&["config", "init", "--force"])), 0);
}

#[test]
fn custom_rules_are_validated_and_applied() {
    let rules = "schema: 1\npack: {id: team, name: Team rules, version: '1.0'}\nrules:\n  - id: TEAM-1\n    title: No print\n    \
                 severity: low\n    confidence: high\n    category: style\n    languages: [python]\n    message: Use the logger.\n    \
                 remediation: Call log.info.\n    match: [{call: {callee: [print]}}]\n    tests:\n      - language: python\n        \
                 bad: \"print(1)\"\n        good: \"log.info(1)\"\n";
    let project = Project::new(
        "rules",
        &[("team.yaml", rules), ("app.py", "print(1)\n"), ("codeforge.toml", "[rules]\npacks = [\"team.yaml\"]\n")],
    );
    let valid = project.run(&["rules", "validate", "team.yaml"]);
    assert_eq!(code(&valid), 0, "{}{}", stdout(&valid), stderr(&valid));
    assert_eq!(rule_ids(&json(&project.run(&["scan", "--format", "json"]))), ["TEAM-1"]);

    project.write("team.yaml", &rules.replace("good: \"log.info(1)\"", "good: \"print(2)\""));
    let invalid = project.run(&["rules", "validate", "team.yaml"]);
    assert_ne!(code(&invalid), 0);
    assert!(format!("{}{}", stdout(&invalid), stderr(&invalid)).contains("TEAM-1"));

    let list = stdout(&project.run(&["rules", "list"]));
    assert!(list.contains("CF-S0101"), "{list}");
    assert!(stdout(&project.run(&["rules", "show", "CF-S0101"])).contains("CWE-89"));
}

#[test]
fn languages_and_syntax_trees_are_printed() {
    let project = Project::new("info", &[("a.py", "x = 1\n")]);
    let languages = json(&project.run(&["languages", "--json"]));
    assert_eq!(languages.as_array().unwrap().len(), 13);
    let tree = stdout(&project.run(&["ast", "a.py"]));
    assert!(tree.contains("module") && tree.contains("integer"), "{tree}");
}

#[test]
fn results_are_kept_for_reports_and_history() {
    let p = Project::new("history", &[("app.py", VULNERABLE)]);
    assert_eq!(code(&p.run(&["history"])), 2, "nothing was scanned yet");
    assert_eq!(code(&p.run(&["scan", "--no-history", "--no-cache"])), 1);
    assert_eq!(code(&p.run(&["scan", "--security"])), 1);
    assert!(!p.path(".codeforge/codeforge.db").exists(), "neither of these scans is kept");

    assert_eq!(code(&p.run(&["scan"])), 1);
    p.write("app.py", "import os\n\nprint(os.name)\n");
    let second = p.run(&["scan"]);
    assert_eq!(code(&second), 0);
    assert!(stdout(&second).contains("Since last scan  0 new, 1 fixed"), "{}", stdout(&second));
    let analyses = json(&p.run(&["history", "--json"]));
    assert_eq!(analyses.as_array().unwrap().len(), 2);
    assert_eq!(analyses[0]["overview"]["changes"], serde_json::json!([0, 1]));
    assert!(stdout(&p.run(&["history"])).contains("E A A"));

    let output = p.run(&["report", "--output", "out.html"]);
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    assert!(std::fs::read_to_string(p.path("out.html")).unwrap().contains("No open findings"));
    let first = json(&p.run(&["report", "--format", "json", "--analysis", "1"]));
    assert_eq!(first["findings"][0]["rule_id"], "CF-S0102");
    assert!(first.get("sources").is_none());
    assert_eq!(code(&p.run(&["report"])), 2);
    assert_eq!(code(&p.run(&["report", "--format", "csv", "--analysis", "9"])), 2);
    assert!(json(&p.run(&["scan", "--format", "json"])).get("sources").is_none());
}

/// Stops the server when a test ends or fails.
struct Server(std::process::Child, String);

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn builds_send_reports_to_a_server() {
    let p = Project::new("server", &[("code/app.py", VULNERABLE)]);
    let program = || {
        let mut command = Command::new(env!("CARGO_BIN_EXE_codeforge"));
        command.current_dir(&p.0).env("CODEFORGE_DATA", p.path("data")).env_remove("CODEFORGE_DATABASE");
        command
    };
    let output = program().arg("serve").output().unwrap();
    assert!(code(&output) == 2 && stderr(&output).contains("codeforge user add"), "{}", stderr(&output));
    let added = program().args(["user", "add", "ada", "--role", "admin"]).output().unwrap();
    let text = stdout(&added);
    let password = text.lines().find_map(|l| l.strip_prefix("Password: ")).unwrap_or_else(|| panic!("{text}"));
    assert_eq!(code(&program().args(["user", "remove", "ada"]).output().unwrap()), 2, "the last administrator");

    let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let address = format!("127.0.0.1:{port}");
    let server = program().args(["serve", "--listen", &address]).spawn().unwrap();
    let server = Server(server, format!("http://{address}"));
    let api = |path: &str| format!("{}/api/v1{path}", server.1);
    let started = std::time::Instant::now();
    while ureq::get(api("/health")).call().is_err() {
        assert!(started.elapsed().as_secs() < 30, "the server does not start");
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    let credentials = serde_json::json!({ "name": "ada", "password": password });
    let signed_in = ureq::post(api("/session")).send_json(credentials).unwrap();
    let cookie = signed_in.headers()["set-cookie"].to_str().unwrap().split(';').next().unwrap().to_string();
    let post = |path: &str, body: serde_json::Value| -> serde_json::Value {
        ureq::post(api(path)).header("Cookie", &cookie).send_json(body).unwrap().body_mut().read_json().unwrap()
    };
    post("/projects", serde_json::json!({ "name": "Shop", "source": { "kind": "upload" }, "public": true }));
    let token = post("/projects/shop/tokens", serde_json::json!({ "name": "build" }));

    let upload = |token: &str, extra: &[&str]| {
        let mut command = program();
        command.args(["scan", "code", "--no-history", "--upload", &server.1, "--project", "shop", "--revision", "abc"]);
        command.args(extra).env("CODEFORGE_TOKEN", token).output().unwrap()
    };
    assert_eq!(code(&upload("cf_wrong", &[])), 3);
    assert_eq!(code(&upload("cf_wrong", &["--security"])), 2);
    let secret = token["secret"].as_str().unwrap();
    let sent = upload(secret, &["--with-source"]);
    assert_eq!(code(&sent), 1, "{}", stderr(&sent));
    let shown: serde_json::Value = ureq::get(api("/projects/shop/analyses/latest/source?path=app.py"))
        .call()
        .unwrap()
        .body_mut()
        .read_json()
        .unwrap();
    assert_eq!(shown["findings"][0]["rule_id"], "CF-S0102");

    // A finding that was accepted on the server does not fail the build.
    let review = format!("/projects/shop/reviews/{}", shown["findings"][0]["fingerprint"].as_str().unwrap());
    let reason = serde_json::json!({ "reason": "Internal tool" });
    ureq::put(api(&review)).header("Cookie", &cookie).send_json(reason).unwrap();
    let sent = upload(secret, &[]);
    assert_eq!(code(&sent), 0, "{}", stderr(&sent));
    assert!(stdout(&sent).contains("With the reviews on the server, the quality gate passed"));
}
