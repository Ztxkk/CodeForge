//! The tests use a temporary SQLite database, or the PostgreSQL server in
//! `CODEFORGE_TEST_DATABASE`. They must be able to share that server.

use super::*;
use codeforge_analyzer::{Options, REVIEWED, Rating, Report, analyze_path};
use codeforge_core::{Config, Severity};
use codeforge_rules::RuleSet;
use std::sync::atomic::{AtomicU32, Ordering};

struct Fixture {
    database: Database,
    directory: std::path::PathBuf,
    /// Distinguishes names in a shared database.
    name: String,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.directory);
    }
}

async fn fixture() -> Fixture {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let unique = format!("{}-{}", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed));
    let directory = std::env::temp_dir().join(format!("codeforge storage #{unique}"));
    std::fs::create_dir_all(directory.join("code/sub")).unwrap();
    let database = match std::env::var("CODEFORGE_TEST_DATABASE") {
        Ok(url) => Database::connect(&url).await.unwrap(),
        Err(_) => Database::open_file(&directory.join("test.db")).await.unwrap(),
    };
    Fixture { database, directory, name: format!("p{unique}") }
}

impl Fixture {
    async fn project(&self) -> Project {
        let change = ProjectChange {
            name: "Demo".into(),
            source: Source::Git { url: "https://example.com/a.git".into(), branch: None },
            public: true,
            config: String::new(),
        };
        self.database.add_project(&self.name, &change, None).await.unwrap()
    }

    fn scan(&self, files: &[(&str, &str)]) -> Report {
        let root = self.directory.join("code");
        for (path, text) in files {
            std::fs::write(root.join(path), text).unwrap();
        }
        let options = Options { keep_sources: true, ..Default::default() };
        analyze_path(&root, &Config::default(), &RuleSet::builtin(), &options).unwrap()
    }
}

const SHELL: &str = "import os\nfrom flask import request\nos.system('ls ' + request.args['d'])\n";
const HASH: &str = "import hashlib\nhashlib.md5(b'x')\npassword = 'Tr0ub4dor&3xyz'\n";

#[tokio::test]
async fn reports_come_back_complete() {
    let f = fixture().await;
    let project = f.project().await;
    let mut report = f.scan(&[("a.py", SHELL), ("sub/b.py", HASH)]);
    let id = f.database.add_report(project.id, report.clone(), Some("abc".into())).await.unwrap();
    let stored = f.database.report(id).await.unwrap().unwrap();
    report.sources.clear();
    assert_eq!(to_json(&stored), to_json(&report));

    let analysis = f.database.latest(project.id).await.unwrap().unwrap();
    assert_eq!((analysis.id, analysis.status, analysis.revision.as_deref()), (id, Status::Done, Some("abc")));
    assert_eq!(analysis.overview.unwrap().summary.findings, report.summary.findings);
    let source = f.database.source(id, "sub/b.py").await.unwrap().unwrap().text;
    assert!(source.contains("hashlib.md5") && !source.contains("Tr0ub4dor"), "{source}");
    assert!(f.database.source(id, "other").await.unwrap().is_none());
}

#[tokio::test]
async fn filters_and_facets_agree() {
    let f = fixture().await;
    let project = f.project().await;
    let id = f.database.add_report(project.id, f.scan(&[("a.py", SHELL), ("sub/b.py", HASH)]), None).await.unwrap();
    let find = async |filter: Filter| f.database.findings(id, &filter, 0, 100).await.unwrap();

    let all = find(Filter::default()).await;
    assert_eq!(all.total as usize, all.findings.len());
    assert_eq!(all.total, all.facets.severity.values().sum::<i64>());
    assert_eq!(all.findings[0].severity, Severity::Critical);

    let critical = find(Filter { severity: vec![Severity::Critical], ..Default::default() }).await;
    assert_eq!(critical.total, all.facets.severity["critical"]);
    assert_eq!(critical.facets.severity, all.facets.severity, "a facet ignores its own filter");
    assert!(critical.facets.rule.len() < all.facets.rule.len());

    let below = find(Filter { path: Some("sub/".into()), ..Default::default() }).await;
    assert!(below.total > 0 && below.findings.iter().all(|f| f.path == "sub/b.py"));
    assert_eq!(find(Filter { path: Some("su".into()), ..Default::default() }).await.total, 0);
    assert_eq!(find(Filter { text: "100%".into(), ..Default::default() }).await.total, 0);
    let words = find(Filter { text: "COMMAND a.py".into(), ..Default::default() }).await;
    assert_eq!(words.findings.iter().map(|f| f.rule_id.as_str()).collect::<Vec<_>>(), ["CF-S0102"]);
    let hostile = Filter { text: "' OR 1=1 --".into(), rule: vec!["'; DROP TABLE users".into()], ..Default::default() };
    assert_eq!(find(hostile).await.total, 0);
    assert_eq!(f.database.findings(id, &Filter::default(), 1, 1).await.unwrap().findings.len(), 1);
}

#[tokio::test]
async fn analyses_are_compared_and_pruned() {
    let f = fixture().await;
    let project = f.project().await;
    let first = f.database.add_report(project.id, f.scan(&[("a.py", SHELL)]), None).await.unwrap();
    let second = f.database.add_report(project.id, f.scan(&[("a.py", "x = 1\n"), ("b.py", HASH)]), None).await.unwrap();
    let report = f.database.report(second).await.unwrap().unwrap();
    let comparison = report.comparison.unwrap();
    assert!(comparison.fixed.iter().any(|f| f.rule_id == "CF-S0102") && !comparison.chosen);
    let new = Filter { state: State::New, ..Default::default() };
    assert_eq!(f.database.findings(second, &new, 0, 9).await.unwrap().total as usize, comparison.new.len());
    assert!(f.database.source(first, "a.py").await.unwrap().is_none(), "source is kept for the latest analysis");

    for _ in 0..KEEP_DETAILS {
        f.database.add_report(project.id, f.scan(&[("a.py", SHELL)]), None).await.unwrap();
    }
    let history = f.database.analyses(project.id, 100).await.unwrap();
    assert_eq!(history.len() as i64, KEEP_DETAILS + 2);
    assert_eq!(history.iter().filter(|a| a.detailed).count() as i64, KEEP_DETAILS);
    assert!(history.iter().all(|a| a.overview.is_some()));
    assert!(f.database.report(first).await.unwrap().is_none());
    f.database.delete_project(project.id).await.unwrap();
    assert!(f.database.analyses(project.id, 100).await.unwrap().is_empty());
}

#[tokio::test]
async fn reviews_change_the_result_and_survive_the_next_analysis() {
    let f = fixture().await;
    let project = f.project().await;
    let id = f.database.add_report(project.id, f.scan(&[("a.py", SHELL)]), None).await.unwrap();
    let before = f.database.report(id).await.unwrap().unwrap();
    assert_eq!(before.ratings.security, Some(Rating::E));
    let finding = before.findings.iter().find(|f| f.rule_id == "CF-S0102").unwrap();

    f.database.accept(project.id, &finding.fingerprint, "Internal tool", "ada").await.unwrap();
    for _ in 0..2 {
        let latest = f.database.latest(project.id).await.unwrap().unwrap();
        let report = f.database.report(latest.id).await.unwrap().unwrap();
        assert_eq!(report.ratings.security, Some(Rating::A));
        assert!(report.gate.passed && report.summary.suppressed == 1);
        let accepted = f.database.finding(latest.id, &finding.fingerprint).await.unwrap().unwrap();
        assert_eq!(accepted.suppression.unwrap().kind, REVIEWED);
        f.database.add_report(project.id, f.scan(&[("a.py", SHELL)]), None).await.unwrap();
    }
    assert!(f.database.reopen(project.id, &finding.fingerprint).await.unwrap());
    assert!(!f.database.reopen(project.id, &finding.fingerprint).await.unwrap());
    let latest = f.database.latest(project.id).await.unwrap().unwrap().id;
    let after = f.database.report(latest).await.unwrap().unwrap();
    assert_eq!((after.ratings.security, after.summary.findings), (Some(Rating::E), before.summary.findings));
}

#[tokio::test]
async fn failed_analyses_do_not_hide_the_last_result() {
    let f = fixture().await;
    let project = f.project().await;
    let done = f.database.add_report(project.id, f.scan(&[("a.py", SHELL)]), None).await.unwrap();
    let failed = f.database.begin_analysis(project.id, Status::Queued).await.unwrap();
    f.database.analysis_running(failed).await.unwrap();
    f.database.fail_analysis(failed, "no network").await.unwrap();
    assert_eq!(f.database.latest(project.id).await.unwrap().unwrap().id, done);
    let entry = f.database.analysis(project.id, failed).await.unwrap().unwrap();
    assert_eq!((entry.status, entry.error.as_deref()), (Status::Failed, Some("no network")));
}

#[tokio::test]
async fn accounts_sessions_and_tokens() {
    let f = fixture().await;
    let (db, name) = (&f.database, f.name.as_str());
    db.add_user(name, "hash", Role::Admin).await.unwrap();
    assert!(matches!(db.add_user(name, "hash", Role::Viewer).await, Err(StorageError::Exists(_))));
    let (user, hash) = db.user(name).await.unwrap().unwrap();
    assert_eq!((user.role, hash.as_str()), (Role::Admin, "hash"));

    let session = format!("{name}-session");
    db.start_session(user.id, &session, 60, "192.0.2.1").await.unwrap();
    assert_eq!(db.session_user(&session).await.unwrap().unwrap().name, name);
    db.set_password(user.id, "other").await.unwrap();
    assert!(db.session_user(&session).await.unwrap().is_none(), "a new password ends all sessions");
    db.start_session(user.id, &session, -1, "192.0.2.1").await.unwrap();
    assert!(db.session_user(&session).await.unwrap().is_none(), "expired");

    let project = f.project().await;
    let token = db.add_token(project.id, "build", &format!("{name}-token")).await.unwrap();
    assert_eq!(db.token_project(&format!("{name}-token")).await.unwrap(), Some(project.id));
    assert!(db.tokens(project.id).await.unwrap()[0].last_used_at.is_some());
    assert!(!db.delete_token(project.id + 1, token.id).await.unwrap());
    assert!(db.delete_token(project.id, token.id).await.unwrap());
    assert_eq!(db.token_project(&format!("{name}-token")).await.unwrap(), None);

    if std::env::var_os("CODEFORGE_TEST_DATABASE").is_none() {
        assert!(!db.set_role(user.id, Role::Viewer).await.unwrap(), "the last administrator stays");
        assert!(!db.delete_user(user.id).await.unwrap());
        assert_eq!(db.users().await.unwrap()[0].role, Role::Admin);
    }
}

#[tokio::test]
async fn members_are_found_blocked_and_erased() {
    let f = fixture().await;
    let db = &f.database;
    let name = format!("Mia_{}", f.name);
    let new = |name: &str| Registration {
        name: name.into(),
        email: Some(format!("{}@Example.com", f.name)),
        password_hash: "hash".into(),
        address: "2001:db8::7".into(),
    };
    let id = db.register(&new(&name)).await.unwrap();
    assert!(
        matches!(db.register(&new(&name.to_uppercase())).await, Err(StorageError::Exists(_))),
        "only the case differs"
    );
    assert_eq!(db.user(&name.to_lowercase()).await.unwrap().unwrap().0.role, Role::Member);

    let mail = format!("{}@example", f.name);
    for search in [name.to_uppercase(), mail, id.to_string()] {
        let (total, found) = db.accounts(&search, 0, 10).await.unwrap();
        assert!(total >= 1 && found.iter().any(|a| a.uid == id), "{search}");
    }
    assert_eq!(db.accounts("' OR 1=1 --", 0, 10).await.unwrap().0, 0);
    assert_eq!(db.accounts(&format!("mia%{}", f.name), 0, 10).await.unwrap().0, 0, "no wildcards");

    let session = format!("{name}-session");
    db.start_session(id, &session, 60, "192.0.2.9").await.unwrap();
    let account = db.account(id).await.unwrap().unwrap();
    assert_eq!((account.sessions, account.last_ip.as_deref()), (1, Some("192.0.2.9")));
    db.block_user(id, "spam").await.unwrap();
    assert!(db.session_user(&session).await.unwrap().is_none());
    db.unblock_user(id).await.unwrap();

    let change = ProjectChange { name: "Mine".into(), source: Source::Upload, public: false, config: String::new() };
    let own = db.add_project(&format!("{}-own", f.name), &change, Some(id)).await.unwrap();
    let shared = f.project().await;
    db.add_report(shared.id, f.scan(&[("a.py", SHELL)]), None).await.unwrap();
    db.accept(shared.id, "x", "ok", &name).await.unwrap();
    db.update_account(id, "Renamed", None).await.unwrap();
    assert_eq!(db.reviews(shared.id).await.unwrap()[0].author, "Renamed");
    assert_eq!(db.projects_of(id).await.unwrap()[0].id, own.id);

    db.expire_personal_data(30, 365).await.unwrap();
    assert!(db.account(id).await.unwrap().unwrap().created_ip.is_some(), "still needed");
    db.expire_personal_data(-1, 365).await.unwrap();
    let account = db.account(id).await.unwrap().unwrap();
    assert_eq!((account.created_ip, account.last_ip), (None, None));

    // The last administrator is a condition of the whole server.
    db.add_user(&format!("{}-admin", f.name), "hash", Role::Admin).await.unwrap();
    assert!(db.delete_user(id).await.unwrap());
    assert!(db.account(id).await.unwrap().is_none() && db.project(&own.slug).await.unwrap().is_none());
    assert_eq!(db.reviews(shared.id).await.unwrap()[0].author, "deleted user");
    assert!(db.size().await.unwrap() > 0);
}

#[tokio::test]
async fn blocked_addresses_are_kept_for_a_while() {
    let f = fixture().await;
    let address = format!("test-{}", f.name);
    f.database.block_address(&address, "attack").await.unwrap();
    f.database.block_address(&address, "attack again").await.unwrap();
    let find = async || f.database.blocked_addresses().await.unwrap().into_iter().find(|b| b.address == address);
    assert_eq!(find().await.unwrap().reason, "attack again");
    assert!(f.database.unblock_address(&address).await.unwrap() && find().await.is_none());
}

/// A database of the first version keeps its content.
#[tokio::test]
async fn older_databases_are_upgraded() {
    if std::env::var_os("CODEFORGE_TEST_DATABASE").is_some() {
        return;
    }
    let f = fixture().await;
    let path = f.directory.join("old.db");
    sqlx::any::install_default_drivers();
    let url = format!("sqlite:{}?mode=rwc", path.to_string_lossy().replace('\\', "/").replace('#', "%23"));
    let pool = AnyPoolOptions::new().max_connections(1).connect(&url).await.unwrap();
    let old = MIGRATIONS[0].replace("{id}", "INTEGER PRIMARY KEY AUTOINCREMENT");
    for statement in old.split(';').map(str::trim).filter(|s| !s.is_empty()).chain([
        "CREATE TABLE schema_version (version BIGINT NOT NULL)",
        "INSERT INTO schema_version (version) VALUES (1)",
        "INSERT INTO users (name, password_hash, role, created_at) VALUES ('admin', 'h', 'admin', '2026-01-01T00:00:00Z')",
        "INSERT INTO projects (slug, name, source, is_public, config, created_at) \
         VALUES ('a', 'A', '{\"kind\":\"upload\"}', 1, '', '2026-01-01T00:00:00Z')",
    ]) {
        sqlx::query(AssertSqlSafe(statement.to_string())).execute(&pool).await.unwrap();
    }
    pool.close().await;
    let database = Database::open_file(&path).await.unwrap();
    assert_eq!(database.user("Admin").await.unwrap().unwrap().0.role, Role::Admin);
    assert_eq!(database.project("a").await.unwrap().unwrap().owner, None);
}

#[tokio::test]
async fn projects_and_packs_can_be_edited() {
    let f = fixture().await;
    let project = f.project().await;
    let change =
        ProjectChange { name: "Renamed".into(), source: Source::Upload, public: false, config: "[gate]\n".into() };
    assert!(matches!(f.database.add_project(&f.name, &change, None).await, Err(StorageError::Exists(_))));
    f.database.update_project(project.id, &change).await.unwrap();
    let changed = f.database.project(&f.name).await.unwrap().unwrap();
    assert_eq!((changed.name.as_str(), changed.source, changed.public), ("Renamed", Source::Upload, false));
    f.database.save_pack(&f.name, "a").await.unwrap();
    f.database.save_pack(&f.name, "b").await.unwrap();
    assert_eq!(f.database.packs().await.unwrap().iter().find(|p| p.name == f.name).unwrap().content, "b");
    assert!(f.database.delete_pack(&f.name).await.unwrap() && !f.database.delete_pack(&f.name).await.unwrap());
}

#[tokio::test]
async fn reopens_databases_and_refuses_newer_ones() {
    let f = fixture().await;
    if std::env::var_os("CODEFORGE_TEST_DATABASE").is_some() {
        return;
    }
    let path = f.directory.join("again.db");
    let database = Database::open_file(&path).await.unwrap();
    drop(Database::open_file(&path).await.unwrap());
    sqlx::query("INSERT INTO schema_version (version) VALUES (99)").execute(&database.pool).await.unwrap();
    database.pool.close().await;
    assert!(matches!(Database::open_file(&path).await, Err(StorageError::TooNew { found: 99, .. })));
    assert!(matches!(Database::connect("mysql://x").await, Err(StorageError::Address)));
}
