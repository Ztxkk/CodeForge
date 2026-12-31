//! Requests over a real connection against a server with a temporary database.

use super::*;
use codeforge_analyzer::{Options, analyze_path};
use codeforge_core::Config;
use codeforge_storage::{ProjectChange, Source};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

const PASSWORD: &str = "correct horse battery";
const SHELL: &str = "import os\nfrom flask import request\nos.system('ls ' + request.args['d'])\n";

struct Fixture {
    runtime: tokio::runtime::Runtime,
    app: App,
    address: SocketAddr,
    directory: PathBuf,
    agent: ureq::Agent,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.directory);
    }
}

struct Answer {
    status: u16,
    headers: axum::http::HeaderMap,
    text: String,
}

impl Answer {
    fn json(&self) -> Value {
        serde_json::from_str(&self.text).unwrap_or_else(|e| panic!("{e}: {}", self.text))
    }

    fn cookie(&self) -> String {
        self.headers["set-cookie"].to_str().unwrap().split(';').next().unwrap().to_string()
    }
}

fn settings(access: Access, data: PathBuf) -> Settings {
    Settings {
        access,
        data,
        behind_proxy: false,
        secure: true,
        threads: 2,
        registration: false,
        operator: "ZTXk".into(),
        contact: "https://example.com/contact".into(),
        storage_limit_mb: 1000,
    }
}

/// Everybody can register, and the header of a proxy tells the address.
fn open_fixture() -> Fixture {
    fixture_with(|s| Settings { registration: true, behind_proxy: true, ..s }, Access::Accounts)
}

fn fixture(access: Access) -> Fixture {
    fixture_with(|s| s, access)
}

fn fixture_with(change: impl Fn(Settings) -> Settings, access: Access) -> Fixture {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let unique = format!("codeforge-api-{}-{}", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed));
    let directory = std::env::temp_dir().join(unique);
    std::fs::create_dir_all(directory.join("code")).unwrap();
    std::fs::write(directory.join("code/app.py"), SHELL).unwrap();
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let settings = change(settings(access, directory.join("data")));
    let (app, address) = runtime.block_on(async {
        let database = Database::open_file(&directory.join("api.db")).await.unwrap();
        for (name, role) in [("ada", Role::Admin), ("vic", Role::Viewer)] {
            database.add_user(name, &hash_password(PASSWORD).unwrap(), role).await.unwrap();
        }
        let app = prepare(database, settings).await.unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let service = router(app.clone()).into_make_service_with_connect_info::<SocketAddr>();
        tokio::spawn(async move { axum::serve(listener, service).await });
        (app, address)
    });
    let agent = ureq::Agent::config_builder().http_status_as_error(false).build().into();
    Fixture { runtime, app, address, directory, agent }
}

impl Fixture {
    fn send(&self, method: &str, path: &str, headers: &[(&str, &str)], body: Option<Value>) -> Answer {
        let mut request = axum::http::Request::builder().method(method).uri(format!("http://{}{path}", self.address));
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        let mut response = match body {
            Some(body) => {
                let request = request.header("content-type", "application/json").body(body.to_string()).unwrap();
                self.agent.run(request).unwrap()
            }
            None => {
                let config = self.agent.configure_request(request.body(()).unwrap());
                self.agent.run(config.allow_non_standard_methods(true).build()).unwrap()
            }
        };
        let text = response.body_mut().read_to_string().unwrap();
        Answer { status: response.status().as_u16(), headers: response.headers().clone(), text }
    }

    fn get(&self, path: &str, cookie: &str) -> Answer {
        self.send("GET", &format!("/api/v1{path}"), &[("cookie", cookie)], None)
    }

    fn post(&self, path: &str, cookie: &str, body: Value) -> Answer {
        self.send("POST", &format!("/api/v1{path}"), &[("cookie", cookie)], Some(body))
    }

    fn put(&self, path: &str, cookie: &str, body: Value) -> Answer {
        self.send("PUT", &format!("/api/v1{path}"), &[("cookie", cookie)], Some(body))
    }

    fn sign_in(&self, name: &str) -> String {
        let answer = self.post("/session", "", json!({ "name": name, "password": PASSWORD }));
        assert_eq!(answer.status, 200, "{}", answer.text);
        answer.cookie()
    }

    /// A project whose code is the directory of the fixture.
    fn local_project(&self, public: bool) -> String {
        let path = self.directory.join("code").to_string_lossy().into_owned();
        let change =
            ProjectChange { name: "Demo".into(), source: Source::Directory { path }, public, config: String::new() };
        self.runtime.block_on(self.app.database.add_project("demo", &change, None)).unwrap().slug
    }

    fn scan(&self, cookie: &str) -> Value {
        let answer = self.post("/projects/demo/analyses", cookie, json!({}));
        assert_eq!(answer.status, 202, "{}", answer.text);
        let id = answer.json()["id"].clone();
        for _ in 0..200 {
            let history = self.get("/projects/demo/analyses", cookie).json();
            let entry = history.as_array().unwrap().iter().find(|a| a["id"] == id).unwrap().clone();
            if entry["status"] == "done" || entry["status"] == "failed" {
                // The project is free again a moment after the result is stored.
                while self.app.jobs.progress(1).is_some() {
                    std::thread::sleep(Duration::from_millis(10));
                }
                return entry;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        panic!("the analysis does not finish");
    }

    fn report(&self) -> Value {
        let options = Options { keep_sources: true, ..Default::default() };
        let root = self.directory.join("code");
        serde_json::to_value(analyze_path(&root, &Config::default(), &RuleSet::builtin(), &options).unwrap()).unwrap()
    }
}

#[test]
fn projects_are_scanned_and_explored() {
    let f = fixture(Access::Accounts);
    f.local_project(true);
    let ada = f.sign_in("ada");
    let entry = f.scan(&ada);
    assert_eq!(entry["status"], "done", "{entry}");
    assert_eq!(entry["overview"]["ratings"]["security"], "E");

    // Everything below is public.
    let base = "/projects/demo/analyses/latest";
    let shown = f.get(base, "").json();
    assert_eq!(shown["report"]["project"]["name"], "Demo");
    let found = f.get(&format!("{base}/findings?severity=critical,high&q=app.py"), "").json();
    assert_eq!(found["findings"][0]["rule_id"], "CF-S0102");
    let fingerprint = found["findings"][0]["fingerprint"].as_str().unwrap();
    let finding = f.get(&format!("{base}/findings/{fingerprint}"), "").json();
    assert_eq!(finding["evidence"].as_array().unwrap().len(), 2);
    assert_eq!(f.get(&format!("{base}/files"), "").json()[0]["path"], "app.py");
    let source = f.get(&format!("{base}/source?path=app.py"), "").json();
    assert_eq!(source["lines"][0], json!([["import", "keyword"], [" os", null]]));
    assert!(f.get(&format!("{base}/graph"), "").json()["nodes"].is_array());
    let html = f.get(&format!("{base}/report?format=html"), "");
    assert!(html.headers["content-disposition"].to_str().unwrap().starts_with("attachment"));
    assert!(html.text.contains("CF-S0102"));

    // Mistakes are explained.
    for (path, status) in [
        ("/projects/demo/analyses/99", 404),
        ("/projects/demo/analyses/x", 404),
        ("/projects/none", 404),
        ("/projects/demo/analyses/latest/findings?severity=urgent", 422),
        ("/projects/demo/analyses/latest/findings?state=accepted", 400),
        ("/projects/demo/analyses/latest/findings?limit=many", 400),
        ("/projects/demo/analyses/latest/source?path=../secret", 404),
        ("/projects/demo/analyses/latest/report?format=pdf", 422),
        ("/nothing", 404),
    ] {
        let answer = f.get(path, "");
        assert_eq!(answer.status, status, "{path}: {}", answer.text);
        assert!(answer.json()["error"]["message"].is_string());
    }
}

#[test]
fn reviews_change_the_quality_gate() {
    let f = fixture(Access::Accounts);
    f.local_project(true);
    let ada = f.sign_in("ada");
    f.scan(&ada);
    let found = f.get("/projects/demo/analyses/latest/findings?rule=CF-S0102", "").json();
    let review = format!("/projects/demo/reviews/{}", found["findings"][0]["fingerprint"].as_str().unwrap());
    assert_eq!(f.put(&review, &ada, json!({ "reason": " " })).status, 422);
    assert_eq!(f.put(&review, "", json!({ "reason": "ok" })).status, 401);
    assert_eq!(f.put(&review, &ada, json!({ "reason": "Internal tool" })).status, 204);
    let gate = |f: &Fixture| f.get("/projects/demo", "").json()["latest"]["overview"]["gate"]["passed"].clone();
    assert_eq!(gate(&f), true);
    assert_eq!(f.get("/projects/demo/reviews", &ada).json()[0]["author"], "ada");
    assert_eq!(f.get("/projects/demo/reviews", "").status, 401);
    assert_eq!(f.send("DELETE", &format!("/api/v1{review}"), &[("cookie", &ada)], None).status, 204);
    assert_eq!(gate(&f), false);
}

#[test]
fn hidden_projects_and_changes_need_the_right_user() {
    let f = fixture(Access::Accounts);
    f.local_project(false);
    let (ada, vic) = (f.sign_in("ada"), f.sign_in("vic"));
    assert_eq!(f.get("/projects/demo", "").status, 404);
    assert_eq!(f.get("/projects", "").json(), json!([]));
    assert_eq!(f.get("/projects/demo", &vic).status, 200);
    let settings = json!({ "name": "X", "source": { "kind": "upload" } });
    for (cookie, status) in [("", 401), (vic.as_str(), 403), ("__Host-codeforge_session=guess", 401)] {
        assert_eq!(f.post("/projects", cookie, settings.clone()).status, status);
        assert_eq!(f.put("/projects/demo", cookie, settings.clone()).status, status);
        assert_eq!(f.post("/projects/demo/analyses", cookie, json!({})).status, status);
        assert_eq!(f.post("/projects/demo/reports", cookie, json!({})).status, status);
        assert_eq!(f.get("/projects/demo/tokens", cookie).status, status);
        assert_eq!(f.get("/users", cookie).status, status);
        assert_eq!(f.put("/packs/a", cookie, json!({ "content": "" })).status, status);
        assert_eq!(f.send("DELETE", "/api/v1/projects/demo", &[("cookie", cookie)], None).status, status);
    }
    assert_eq!(f.post("/projects", &ada, settings.clone()).status, 201);
    let second = f.post("/projects", &ada, settings);
    assert!(second.status == 201 && second.json()["slug"].as_str().unwrap().starts_with("x-"), "{}", second.text);
    let chosen = json!({ "name": "X", "slug": "x", "source": { "kind": "upload" } });
    assert_eq!(f.post("/projects", &ada, chosen).status, 409);
    assert_eq!(f.send("DELETE", "/api/v1/projects/x", &[("cookie", &ada)], None).status, 204);
}

#[test]
fn settings_of_projects_are_checked() {
    let f = fixture(Access::Accounts);
    let ada = f.sign_in("ada");
    let try_source = |source: Value| f.post("/projects", &ada, json!({ "name": "A", "source": source })).status;
    assert_eq!(try_source(json!({ "kind": "directory", "path": "/etc" })), 422);
    assert_eq!(try_source(json!({ "kind": "git", "url": "https://127.0.0.1/x" })), 422);
    assert_eq!(try_source(json!({ "kind": "git", "url": "https://example.com/x", "branch": "--upload-pack=x" })), 422);
    let config = |text: &str| json!({ "name": "A", "source": { "kind": "upload" }, "config": text });
    let answer = f.post("/projects", &ada, config("[thresholds]\nparameter = 3\n"));
    assert!(answer.status == 422 && answer.text.contains("parameter"), "{}", answer.text);
    assert_eq!(f.post("/projects", &ada, config("[rules]\npacks = [\"/etc/passwd\"]\n")).status, 422);
    assert_eq!(f.post("/projects", &ada, config("[thresholds]\nparameters = 3\n")).status, 201);
}

#[test]
fn builds_upload_reports_with_a_token() {
    let f = fixture(Access::Accounts);
    f.local_project(false);
    let ada = f.sign_in("ada");
    let created = f.post("/projects/demo/tokens", &ada, json!({ "name": "build" })).json();
    let bearer = format!("Bearer {}", created["secret"].as_str().unwrap());
    let upload = |slug: &str, bearer: &str, body: Value| {
        f.send(
            "POST",
            &format!("/api/v1/projects/{slug}/reports?revision=abc"),
            &[("authorization", bearer)],
            Some(body),
        )
    };
    let answer = upload("demo", &bearer, f.report());
    assert_eq!((answer.status, &answer.json()["gate_passed"]), (201, &json!(false)), "{}", answer.text);
    assert_eq!(f.get("/projects/demo", &ada).json()["latest"]["revision"], "abc");
    assert_eq!(f.get("/projects/demo/analyses/latest/source?path=app.py", &ada).status, 200);

    f.post("/projects", &ada, json!({ "name": "Other", "source": { "kind": "upload" } }));
    assert_eq!(upload("other", &bearer, f.report()).status, 403);
    assert_eq!(upload("demo", "Bearer cf_guess", f.report()).status, 403);
    assert_eq!(upload("demo", &bearer, json!({ "a": 1 })).status, 422);
    let mut future = f.report();
    future["schema_version"] = 99.into();
    assert!(upload("demo", &bearer, future).text.contains("schema version 99"));
    let headers = [("authorization", bearer.as_str())];
    assert_eq!(f.send("GET", "/api/v1/users", &headers, None).status, 401, "a token only uploads");

    let id = &created["token"]["id"];
    assert_eq!(f.send("DELETE", &format!("/api/v1/projects/demo/tokens/{id}"), &[("cookie", &ada)], None).status, 204);
    assert_eq!(upload("demo", &bearer, f.report()).status, 403);
}

#[test]
fn sessions_begin_and_end() {
    let f = fixture(Access::Accounts);
    let answer = f.post("/session", "", json!({ "name": "ada", "password": PASSWORD }));
    let cookie = answer.headers["set-cookie"].to_str().unwrap();
    assert!(["HttpOnly", "SameSite=Strict", "Secure"].iter().all(|a| cookie.contains(a)), "{cookie}");
    assert!(!answer.text.contains("argon2") && answer.headers["cache-control"] == "no-store");
    let ada = answer.cookie();
    assert_eq!(f.get("/session", &ada).json()["user"]["name"], "ada");
    assert_eq!(f.send("DELETE", "/api/v1/session", &[("cookie", &ada)], None).status, 204);
    assert_eq!(f.get("/session", &ada).json()["user"], Value::Null);

    let vic = f.sign_in("vic");
    let change = json!({ "current": PASSWORD, "new": "another long password" });
    assert_eq!(f.put("/password", &vic, json!({ "current": "wrong", "new": "another long password" })).status, 422);
    assert_eq!(f.put("/password", &vic, change).status, 204);
    assert_eq!(f.get("/session", &vic).json()["user"], Value::Null);

    // The wrong password above was the first of ten.
    for _ in 0..9 {
        assert_eq!(f.post("/session", "", json!({ "name": "nobody", "password": "x" })).status, 401);
    }
    assert_eq!(f.post("/session", "", json!({ "name": "ada", "password": PASSWORD })).status, 429);
}

#[test]
fn users_are_managed_by_administrators() {
    let f = fixture(Access::Accounts);
    let ada = f.sign_in("ada");
    let new = |name: &str, password: &str| json!({ "name": name, "password": password, "role": "viewer" });
    assert_eq!(f.post("/users", &ada, new("bob", "short")).status, 422);
    assert_eq!(f.post("/users", &ada, new("b b", PASSWORD)).status, 422);
    assert_eq!(f.post("/users", &ada, new("bob", PASSWORD)).status, 201);
    assert_eq!(f.post("/users", &ada, new("bob", PASSWORD)).status, 409);
    let uid = |name: &str| f.get(&format!("/users?q={name}"), &ada).json()["users"][0]["uid"].as_i64().unwrap();
    let (own, bob) = (uid("ada"), uid("bob"));
    assert_eq!(f.put(&format!("/users/{own}"), &ada, json!({ "role": "viewer" })).status, 409);
    assert_eq!(f.put(&format!("/users/{bob}"), &ada, json!({ "role": "admin" })).status, 204);
    let users = f.get("/users", &ada);
    assert!(!users.text.contains("argon2") && users.json()["total"] == 3);
    assert_eq!(f.send("DELETE", &format!("/api/v1/users/{bob}"), &[("cookie", &ada)], None).status, 204);
    assert_eq!(f.get(&format!("/users/{bob}"), &ada).status, 404);
}

/// Requests of visitors with different addresses.
impl Fixture {
    fn from(&self, address: &str, method: &str, path: &str, cookie: &str, body: Option<Value>) -> Answer {
        let headers = [("cookie", cookie), ("x-forwarded-for", address)];
        self.send(method, &format!("/api/v1{path}"), &headers, body)
    }

    fn register(&self, address: &str, name: &str) -> Answer {
        let body =
            json!({ "name": name, "email": format!("{name}@example.com"), "password": PASSWORD, "accept_terms": true });
        self.from(address, "POST", "/account", "", Some(body))
    }

    fn try_password(&self, address: &str, name: &str, password: &str) -> u16 {
        self.from(address, "POST", "/session", "", Some(json!({ "name": name, "password": password }))).status
    }
}

#[test]
fn everybody_can_register_where_it_is_allowed() {
    let closed = fixture(Access::Accounts);
    assert_eq!(closed.register("192.0.2.1", "mia").status, 403);
    assert_eq!(closed.get("/session", "").json()["registration"], false);

    let f = open_fixture();
    let new = |change: Value| {
        let mut body = json!({ "name": "mia", "password": PASSWORD, "accept_terms": true });
        body.as_object_mut().unwrap().extend(change.as_object().unwrap().clone());
        f.from("192.0.2.1", "POST", "/account", "", Some(body)).status
    };
    assert_eq!(new(json!({ "accept_terms": false })), 422);
    assert_eq!(new(json!({ "password": "password123" })), 422);
    assert_eq!(new(json!({ "email": "nonsense" })), 422);
    assert_eq!(new(json!({ "name": "ZTXK" })), 422, "the name of the operator");
    assert_eq!(new(json!({ "role": "admin" })), 422, "nobody chooses a role");
    assert_eq!(new(json!({ "name": "Ada" })), 409, "only the case differs");

    let answer = f.register("192.0.2.1", "Mia");
    assert_eq!(answer.status, 201, "{}", answer.text);
    let mia = answer.cookie();
    let account = f.from("192.0.2.1", "GET", "/account", &mia, None).json();
    assert_eq!(
        (&account["role"], &account["last_ip"], &account["sessions"]),
        (&json!("member"), &json!("192.0.2.1"), &json!(1))
    );
    assert_eq!(f.try_password("192.0.2.1", "mIA", PASSWORD), 200);

    // One address cannot create many accounts, another one still can.
    assert_eq!(f.register("192.0.2.1", "mia2").status, 201);
    assert_eq!(f.register("192.0.2.1", "mia3").status, 201);
    assert_eq!(f.register("192.0.2.1", "mia4").status, 429);
    assert_eq!(f.register("192.0.2.2", "mia4").status, 201);
}

#[test]
fn members_reach_only_their_own_projects() {
    let f = open_fixture();
    f.local_project(false);
    let (mia, eve) = (f.register("192.0.2.1", "mia").cookie(), f.register("192.0.2.2", "eve").cookie());
    let project = |name: &str| json!({ "name": name, "source": { "kind": "upload" } });
    let own = f.from("192.0.2.1", "POST", "/projects", &mia, Some(project("Secret plan")));
    assert_eq!(own.status, 201, "{}", own.text);
    let as_eve = |method: &str, path: &str, body: Option<Value>| f.from("192.0.2.2", method, path, &eve, body).status;

    for slug in ["secret-plan", "demo"] {
        let base = format!("/projects/{slug}");
        assert_eq!(as_eve("GET", &base, None), 404);
        assert_eq!(as_eve("PUT", &base, Some(project("Mine now"))), 404);
        assert_eq!(as_eve("DELETE", &base, None), 404);
        assert_eq!(as_eve("GET", &format!("{base}/tokens"), None), 404);
        assert_eq!(as_eve("POST", &format!("{base}/tokens"), Some(json!({ "name": "x" }))), 404);
        assert_eq!(as_eve("POST", &format!("{base}/analyses"), Some(json!({}))), 404);
        assert_eq!(as_eve("POST", &format!("{base}/reports"), Some(json!({}))), 404);
        assert_eq!(as_eve("GET", &format!("{base}/reviews"), None), 404);
        assert_eq!(as_eve("PUT", &format!("{base}/reviews/x"), Some(json!({ "reason": "x" }))), 404);
    }
    assert_eq!(f.from("192.0.2.2", "GET", "/projects", &eve, None).json(), json!([]));
    // A taken name does not tell that somebody has a project with it.
    let same = f.from("192.0.2.2", "POST", "/projects", &eve, Some(project("Secret plan")));
    assert_eq!(same.status, 201);

    // Public projects can be read, but not changed, and hide who is behind them.
    let mut public = project("Secret plan");
    public["public"] = true.into();
    assert_eq!(f.from("192.0.2.1", "PUT", "/projects/secret-plan", &mia, Some(public)).status, 200);
    let seen = f.from("192.0.2.2", "GET", "/projects/secret-plan", &eve, None).json();
    assert_eq!((&seen["can_manage"], &seen["owner"]), (&json!(false), &Value::Null));
    assert_eq!(as_eve("DELETE", "/projects/secret-plan", None), 403);
    assert_eq!(as_eve("GET", "/projects/secret-plan/reviews", None), 403);

    for path in ["/users", "/users/1", "/packs", "/blocked-addresses"] {
        assert_eq!(as_eve("GET", path, None), 403, "{path}");
    }
    assert_eq!(as_eve("PUT", "/users/1", Some(json!({ "password": "another long password" }))), 403);
    assert_eq!(as_eve("PUT", "/blocked-addresses/192.0.2.1", Some(json!({ "reason": "x" }))), 403);

    let port = json!({ "name": "A", "source": { "kind": "git", "url": "https://example.com:8443/a" } });
    assert_eq!(as_eve("POST", "/projects", Some(port)), 422);
    for i in 0..9 {
        assert_eq!(as_eve("POST", "/projects", Some(project(&format!("P{i}")))), 201);
    }
    assert_eq!(as_eve("POST", "/projects", Some(project("One too many"))), 409);
}

#[test]
fn guessing_passwords_is_stopped_without_locking_out_the_user() {
    let f = open_fixture();
    f.register("192.0.2.1", "mia");
    f.register("192.0.2.66", "eve");
    // Signing in to an own account in between does not reset the limit.
    for i in 0..10 {
        assert_eq!(f.try_password("192.0.2.66", "mia", "wrong password"), 401, "{i}");
        if i % 4 == 0 {
            assert_eq!(f.try_password("192.0.2.66", "eve", PASSWORD), 200);
        }
    }
    assert_eq!(f.try_password("192.0.2.66", "mia", PASSWORD), 429);

    // Many addresses together are stopped as well, whether the name exists or not.
    for name in ["mia", "nobody"] {
        let answers: Vec<u16> =
            (0..30).map(|i| f.try_password(&format!("198.51.100.{i}"), name, "wrong password")).collect();
        assert!(answers.contains(&401) && answers.last() == Some(&429), "{name}: {answers:?}");
    }
    assert_eq!(f.try_password("203.0.113.5", "mia", PASSWORD), 429);
    assert_eq!(f.try_password("192.0.2.1", "mia", PASSWORD), 200, "her own address");

    // One customer has many IPv6 addresses.
    let answers: Vec<u16> = (0..12).map(|i| f.try_password(&format!("2001:db8::{i}"), &format!("n{i}"), "x")).collect();
    assert_eq!(answers.last(), Some(&429));
}

#[test]
fn simultaneous_guesses_do_not_pass_the_limit() {
    let f = open_fixture();
    let answers: Vec<u16> = std::thread::scope(|scope| {
        let threads: Vec<_> =
            (0..40).map(|_| scope.spawn(|| f.try_password("192.0.2.66", "ada", "wrong password"))).collect();
        threads.into_iter().map(|t| t.join().unwrap()).collect()
    });
    assert_eq!(answers.iter().filter(|a| **a == 401).count(), 10, "{answers:?}");
}

#[test]
fn administrators_block_users_and_addresses() {
    let f = open_fixture();
    let ada =
        f.from("203.0.113.1", "POST", "/session", "", Some(json!({ "name": "ada", "password": PASSWORD }))).cookie();
    let mia = f.register("192.0.2.1", "mia").cookie();
    let admin = |method: &str, path: &str, body: Option<Value>| f.from("203.0.113.1", method, path, &ada, body);
    f.from("192.0.2.1", "POST", "/projects", &mia, Some(json!({ "name": "Mine", "source": { "kind": "upload" } })));
    let token = f.from("192.0.2.1", "POST", "/projects/mine/tokens", &mia, Some(json!({ "name": "build" }))).json();
    let bearer = format!("Bearer {}", token["secret"].as_str().unwrap());
    let upload = || {
        let headers = [("authorization", bearer.as_str()), ("x-forwarded-for", "198.51.100.7")];
        f.send("POST", "/api/v1/projects/mine/reports", &headers, Some(f.report())).status
    };
    assert_eq!(upload(), 201);

    // Search by name, email, id and address.
    let uid = admin("GET", "/users?q=MIA", None).json()["users"][0]["uid"].as_i64().unwrap();
    for q in ["mia@example", &uid.to_string(), "192.0.2.1"] {
        let found = admin("GET", &format!("/users?q={q}"), None).json();
        assert!(found["users"].as_array().unwrap().iter().any(|u| u["uid"] == uid), "{q}: {found}");
    }

    let user = format!("/users/{uid}");
    assert_eq!(admin("PUT", &format!("{user}/block"), Some(json!({ "reason": " " }))).status, 422);
    assert_eq!(admin("PUT", &format!("{user}/block"), Some(json!({ "reason": "spam" }))).status, 204);
    assert_eq!(f.from("192.0.2.1", "GET", "/session", &mia, None).json()["user"], Value::Null, "signed out at once");
    assert_eq!(f.try_password("192.0.2.1", "mia", "wrong password"), 401, "only the user learns about the block");
    let refused = f.from("192.0.2.1", "POST", "/session", "", Some(json!({ "name": "mia", "password": PASSWORD })));
    assert!(refused.status == 403 && refused.text.contains("blocked") && refused.text.contains("example.com/contact"));
    assert_eq!(upload(), 403, "tokens of blocked users");
    assert_eq!(admin("DELETE", &format!("{user}/block"), None).status, 204);
    assert_eq!(f.try_password("192.0.2.1", "mia", PASSWORD), 200);

    assert_eq!(admin("PUT", "/users/1/block", Some(json!({ "reason": "x" }))).status, 409, "administrators");
    assert_eq!(
        admin("PUT", "/blocked-addresses/203.0.113.1", Some(json!({ "reason": "x" }))).status,
        409,
        "own address"
    );
    assert_eq!(admin("PUT", "/blocked-addresses/nonsense", Some(json!({ "reason": "x" }))).status, 422);
    assert_eq!(admin("PUT", "/blocked-addresses/192.0.2.1", Some(json!({ "reason": "attack" }))).status, 204);
    let answer = f.from("192.0.2.1", "GET", "/session", "", None);
    assert_eq!((answer.status, &answer.json()["error"]["code"]), (403, &json!("blocked")));
    // The last entry counts, because the proxy adds it.
    assert_eq!(f.from("198.51.100.9, 192.0.2.1", "GET", "/projects", "", None).status, 403);
    assert_eq!(f.from("192.0.2.2", "GET", "/projects", "", None).status, 200);
    assert_eq!(f.send("GET", "/privacy", &[("x-forwarded-for", "192.0.2.1")], None).status, 200, "pages stay readable");
    assert_eq!(admin("GET", "/blocked-addresses", None).json()[0]["reason"], "attack");
    assert_eq!(admin("DELETE", "/blocked-addresses/192.0.2.1", None).status, 204);
    assert_eq!(f.from("192.0.2.1", "GET", "/projects", "", None).status, 200);
}

#[test]
fn administrators_edit_sign_out_and_erase_users() {
    let f = open_fixture();
    let ada = f.sign_in("ada");
    let mia = f.register("192.0.2.1", "mia").cookie();
    let uid = f.get("/users?q=mia", &ada).json()["users"][0]["uid"].clone();
    let user = format!("/users/{uid}");
    let who = |cookie: &str| f.from("192.0.2.1", "GET", "/session", cookie, None).json()["user"]["name"].clone();

    assert_eq!(f.put(&user, &ada, json!({ "name": "maria", "email": "new@example.com" })).status, 204);
    assert_eq!(who(&mia), "maria", "the session goes on");
    assert_eq!(f.put(&user, &ada, json!({ "name": "vic" })).status, 409);
    assert_eq!(f.send("DELETE", &format!("/api/v1{user}/sessions"), &[("cookie", &ada)], None).status, 204);
    assert_eq!(who(&mia), Value::Null);
    assert_eq!(f.put(&user, &ada, json!({ "password": "a completely new one" })).status, 204);
    assert_eq!(f.try_password("192.0.2.1", "maria", PASSWORD), 401);
    assert_eq!(f.try_password("192.0.2.1", "maria", "a completely new one"), 200);

    assert_eq!(f.send("DELETE", &format!("/api/v1{user}"), &[("cookie", &ada)], None).status, 204);
    assert_eq!(f.get("/users?q=maria", &ada).json()["total"], 0);
}

#[test]
fn users_see_take_along_and_delete_their_data() {
    let f = open_fixture();
    let mia = f.register("192.0.2.1", "mia").cookie();
    let own = |method: &str, path: &str, body: Option<Value>| f.from("192.0.2.1", method, path, &mia, body);
    own("POST", "/projects", Some(json!({ "name": "Mine", "source": { "kind": "upload" }, "public": true })));
    let data = own("GET", "/account/export", None);
    assert!(data.headers["content-disposition"].to_str().unwrap().starts_with("attachment"));
    assert_eq!(
        (&data.json()["account"]["email"], &data.json()["projects"][0]["project"]["name"]),
        (&json!("mia@example.com"), &json!("Mine"))
    );
    assert!(!data.text.contains("argon2"));

    assert_eq!(own("PUT", "/account", Some(json!({ "email": "", "password": "wrong password" }))).status, 422);
    assert_eq!(own("PUT", "/account", Some(json!({ "email": "", "password": PASSWORD }))).status, 204);
    assert_eq!(own("GET", "/account", None).json()["email"], Value::Null);
    assert_eq!(own("DELETE", "/account", Some(json!({ "password": "wrong password" }))).status, 422);
    let gone = own("DELETE", "/account", Some(json!({ "password": PASSWORD })));
    assert!(gone.status == 204 && gone.headers["set-cookie"].to_str().unwrap().contains("Max-Age=0"));
    assert_eq!(own("GET", "/account", None).status, 401);
    assert_eq!(f.from("192.0.2.1", "GET", "/projects/mine", "", None).status, 404);

    let ada = f.sign_in("ada");
    let last = f.from("192.0.2.3", "DELETE", "/account", &ada, Some(json!({ "password": PASSWORD })));
    assert_eq!(last.status, 409, "the last administrator");
}

#[test]
fn folders_are_analyzed_and_not_kept() {
    let f = open_fixture();
    let mia = f.register("192.0.2.1", "mia").cookie();
    let own = |method: &str, path: &str, body: Option<Value>| f.from("192.0.2.1", method, path, &mia, body);
    assert_eq!(own("POST", "/projects", Some(json!({ "name": "Shop", "source": { "kind": "folder" } }))).status, 201);
    let send = |files: Value| own("POST", "/projects/shop/folder", Some(json!({ "files": files })));
    let work = || std::fs::read_dir(f.directory.join("data/work")).map_or(0, |d| d.count());
    let finish = || {
        for _ in 0..200 {
            let history = own("GET", "/projects/shop/analyses", None).json();
            if history[0]["status"] == "done" || history[0]["status"] == "failed" {
                while f.app.jobs.progress(1).is_some() {
                    std::thread::sleep(Duration::from_millis(10));
                }
                return history[0].clone();
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        panic!("the analysis does not finish");
    };

    // Attacks on the server stop the upload before anything is written.
    for path in ["../../evil.py", "/etc/evil.py", "a/..\\..\\evil.py", "C:/evil.py"] {
        let answer = send(json!([{ "path": "app.py", "content": SHELL }, { "path": path, "content": "x = 1" }]));
        assert!(answer.status == 422 && answer.text.contains("attack"), "{path}: {}", answer.text);
    }
    assert_eq!(send(json!([])).status, 422);
    assert_eq!(work(), 0);

    // Code that is only dangerous when it runs is analyzed like any other, and a strange name is reported.
    let bomb = "import os\nos.system('rm -rf /')\n";
    let answer = send(json!([
        { "path": "app.py", "content": SHELL },
        { "path": "src/bomb.py", "content": bomb },
        { "path": "src/a:b.py", "content": "x = 1" },
    ]));
    assert_eq!(answer.status, 202, "{}", answer.text);
    let entry = finish();
    assert_eq!((&entry["status"], &entry["overview"]["summary"]["files"]), (&json!("done"), &json!(2)), "{entry}");
    assert_eq!(work(), 0, "the files are deleted");
    let report = own("GET", "/projects/shop/analyses/latest", None).json();
    assert!(report["report"]["diagnostics"].as_array().unwrap().iter().any(|d| d["path"] == "src/a:b.py"));
    assert!(own("GET", "/projects/shop/analyses/latest/findings", None).text.contains("CF-S0102"));

    // The configuration of the folder cannot read files of the server.
    let config = "[rules]\npacks = [\"../../../api.db\"]\n";
    send(json!([{ "path": "a.py", "content": "x = 1" }, { "path": "codeforge.toml", "content": config }]));
    let entry = finish();
    assert!(entry["status"] == "failed" && entry["error"].as_str().unwrap().contains("outside"), "{entry}");
    assert_eq!(own("POST", "/projects/shop/analyses", Some(json!({}))).status, 409, "the files are gone");
    assert_eq!(f.from("192.0.2.2", "POST", "/projects/shop/folder", "", Some(json!({ "files": [] }))).status, 401);
}

/// The dashboard sends the files that the analyzer can read.
#[test]
fn the_dashboard_knows_the_file_types() {
    let code = include_str!("../../dashboard/src/folder.ts");
    let list = |name: &str| -> Vec<&str> {
        let text = code.split(&format!("const {name} =")).nth(1).unwrap();
        text.split('"').nth(1).unwrap().split(' ').collect()
    };
    let known: Vec<_> = list("EXTENSIONS")
        .iter()
        .filter_map(|e| codeforge_core::Language::from_path(format!("a.{e}").as_ref()))
        .collect();
    assert_eq!(known.len() + 1, list("EXTENSIONS").len(), "all but csproj are languages");
    assert!(codeforge_core::Language::ALL.iter().all(|l| known.contains(l)));
    let names = list("NAMES");
    assert!(codeforge_core::discovery::MANIFESTS.iter().all(|m| names.contains(m)));
}

#[test]
fn very_many_requests_are_refused() {
    let f = open_fixture();
    let flood = |address: &str| {
        let status = |_| f.from(address, "GET", "/languages", "", None).status;
        (0..601).map(status).filter(|s| *s == 429).count()
    };
    assert_eq!(flood("192.0.2.66"), 1);
    assert_eq!(f.from("192.0.2.1", "GET", "/languages", "", None).status, 200);
}

#[test]
fn members_cannot_fill_the_disk() {
    let f = fixture_with(|s| Settings { registration: true, storage_limit_mb: 0, ..s }, Access::Accounts);
    f.local_project(false);
    let body = json!({ "name": "mia", "password": PASSWORD, "accept_terms": true });
    let mia = f.post("/account", "", body).cookie();
    f.post("/projects", &mia, json!({ "name": "Mine", "source": { "kind": "upload" } }));
    assert_eq!(f.post("/projects/mine/reports", &mia, f.report()).status, 429);
    assert_eq!(f.post("/projects/demo/reports", &f.sign_in("ada"), f.report()).status, 201);
}

#[test]
fn refused_requests_are_read_to_the_end() {
    use std::io::{Read, Write};
    let f = fixture(Access::Accounts);
    let mut connection = std::net::TcpStream::connect(f.address).unwrap();
    connection.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let mut answer = |head: &str, body: &str| {
        connection.write_all(head.as_bytes()).unwrap();
        std::thread::sleep(Duration::from_millis(100));
        connection.write_all(body.as_bytes()).unwrap();
        let mut buffer = [0; 4096];
        let length = connection.read(&mut buffer).unwrap();
        String::from_utf8_lossy(&buffer[..length]).into_owned()
    };
    let head = "POST /api/v1/projects HTTP/1.1\r\nhost: localhost\r\ncontent-type: application/json\r\ncontent-length: 2\r\n\r\n";
    assert!(answer(head, "{}").starts_with("HTTP/1.1 401"));
    assert!(answer("GET /api/v1/health HTTP/1.1\r\nhost: localhost\r\n\r\n", "").starts_with("HTTP/1.1 200"));
}

#[test]
fn requests_of_other_sites_are_refused() {
    let f = fixture(Access::Accounts);
    let body = || Some(json!({ "name": "ada", "password": PASSWORD }));
    let own = format!("http://{}", f.address);
    let sign_in = |headers: &[(&str, &str)]| f.send("POST", "/api/v1/session", headers, body()).status;
    assert_eq!(sign_in(&[("origin", &own)]), 200);
    assert_eq!(sign_in(&[("origin", "https://evil.example")]), 403);
    assert_eq!(sign_in(&[("origin", "null")]), 403);
    assert_eq!(sign_in(&[("sec-fetch-site", "cross-site")]), 403);
    let page = f.send("GET", "/", &[], None);
    assert!(page.headers["content-security-policy"].to_str().unwrap().contains("frame-ancestors 'none'"));
    assert_eq!(page.headers["x-content-type-options"], "nosniff");
}

#[test]
fn the_local_dashboard_answers_only_this_computer() {
    let f = fixture(Access::Local);
    f.local_project(false);
    assert_eq!(f.get("/projects/demo", "").status, 200);
    assert_eq!(f.scan("")["status"], "done");
    let try_with = |header: (&str, &str)| f.send("GET", "/api/v1/projects", &[header], None).status;
    assert_eq!(try_with(("host", "rebound.example")), 403);
    assert_eq!(try_with(("x-forwarded-for", "192.0.2.1")), 403);
    assert_eq!(f.post("/session", "", json!({ "name": "ada", "password": PASSWORD })).status, 409);

    let result = f.runtime.block_on(async {
        let listener = TcpListener::bind("0.0.0.0:0").await.unwrap();
        serve(listener, f.app.database.clone(), settings(Access::Local, f.directory.clone())).await
    });
    assert!(matches!(result, Err(ServeError::NotLocal)));
    let result = f.runtime.block_on(async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let open = settings(Access::Accounts, f.directory.clone());
        let open = Settings { registration: true, contact: " ".into(), ..open };
        serve(listener, f.app.database.clone(), open).await
    });
    assert!(matches!(result, Err(ServeError::NoOperator)));
}

#[test]
fn stored_packs_apply_to_scans() {
    let f = fixture(Access::Accounts);
    f.local_project(false);
    let ada = f.sign_in("ada");
    let pack = |message: &str| {
        format!(
            "schema: 1\npack: {{ id: team, name: Team, version: 1.0.0 }}\nrules:\n  - id: TEAM-1\n    title: No shell\n    \
             severity: low\n    confidence: high\n    category: style\n    languages: [python]\n    message: {message}\n    \
             remediation: Use subprocess\n    match:\n      - call: {{ callee: [os.system] }}\n"
        )
    };
    let broken = f.put("/packs/team", &ada, json!({ "content": "schema: 1\n" }));
    assert_eq!(broken.status, 422, "{}", broken.text);
    let saved = f.put("/packs/team", &ada, json!({ "content": pack("Avoid the shell") }));
    assert_eq!((saved.status, &saved.json()["rules"]), (200, &json!(1)), "{}", saved.text);
    assert_eq!(f.put("/packs/team", &ada, json!({ "content": pack("Changed") })).status, 200);
    assert_eq!(f.put("/packs/copy", &ada, json!({ "content": pack("Again") })).status, 422, "duplicate rule");
    let rules = f.get("/rules", "").json();
    assert!(rules.as_array().unwrap().iter().any(|r| r["id"] == "TEAM-1" && r["message"] == "Changed"));
    f.scan(&ada);
    let found = f.get("/projects/demo/analyses/latest/findings?rule=TEAM-1", &ada).json();
    assert_eq!(found["total"], 1);
    assert_eq!(f.send("DELETE", "/api/v1/packs/team", &[("cookie", &ada)], None).status, 204);
    assert!(!f.get("/rules", "").text.contains("TEAM-1"));
}

/// The description lists exactly the routes of the server.
#[test]
fn the_description_is_complete() {
    let document: serde_yaml_ng::Value = serde_yaml_ng::from_str(OPENAPI).unwrap();
    let mut described = Vec::new();
    for (path, item) in document["paths"].as_mapping().unwrap() {
        for method in ["get", "put", "post", "delete"] {
            if item.get(method).is_some() {
                described.push(format!("{method} {}", path.as_str().unwrap()));
            }
        }
    }
    let code = include_str!("lib.rs");
    let mut routes = Vec::new();
    for route in code.split(".route(").skip(1) {
        let path = route.split('"').nth(1).unwrap();
        let handlers = route.split(".fallback").next().unwrap();
        for method in ["get", "put", "post", "delete"] {
            if handlers.contains(&format!("{method}(")) {
                routes.push(format!("{method} {path}"));
            }
        }
    }
    described.sort();
    routes.sort();
    assert_eq!(described, routes);
}
