//! REST API below `/api/v1`, described by `openapi.yaml`, and host of the dashboard.

mod accounts;
mod analyses;
mod assets;
mod auth;
mod error;
mod folder;
mod git;
mod jobs;
mod limits;
mod projects;
mod rules;
#[cfg(test)]
mod tests;

pub use accounts::check_user_name;
pub use auth::{Access, hash_password};
pub use codeforge_storage as storage;

use axum::extract::DefaultBodyLimit;
use axum::routing::{delete, get, post, put};
use axum::{Json, Router, middleware};
use codeforge_rules::RuleSet;
use codeforge_storage::{Database, Role};
use error::{ApiError, ApiResult};
use serde_json::{Value, json};
use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::Semaphore;

/// Reports of large projects are big.
const MAX_REPORT_BYTES: usize = 64 * 1024 * 1024;
const MAX_BODY_BYTES: usize = 1024 * 1024;
/// How long addresses of users are kept, for finding attackers.
const ADDRESS_DAYS: i64 = 30;
/// Providers give addresses to other customers, so blocks end at some time.
const BLOCK_DAYS: i64 = 365;
const OPENAPI: &str = include_str!("../openapi.yaml");

/// Settings of a server.
pub struct Settings {
    pub access: Access,
    /// Working copies and caches.
    pub data: PathBuf,
    /// Trust `X-Forwarded-For` for the address of clients.
    pub behind_proxy: bool,
    /// Browsers reach the server through https, so cookies are limited to it.
    pub secure: bool,
    /// Threads per analysis. 0 uses all cores.
    pub threads: usize,
    /// Whether everybody can create an account.
    pub registration: bool,
    /// Who runs the server. The privacy policy names the operator.
    pub operator: String,
    /// Email or web address of the operator.
    pub contact: String,
    /// When the database reaches this size, members cannot add results any more.
    pub storage_limit_mb: u64,
}

pub(crate) struct Server {
    database: Database,
    access: Access,
    data: PathBuf,
    behind_proxy: bool,
    secure: bool,
    threads: usize,
    registration: bool,
    operator: String,
    contact: String,
    storage_limit_mb: u64,
    /// Built-in rules and the packs of this server.
    rules: RwLock<Arc<RuleSet>>,
    jobs: jobs::Jobs,
    limits: limits::Limits,
    hashing: Semaphore,
    blocked: RwLock<HashSet<IpAddr>>,
}

pub(crate) type App = Arc<Server>;

impl Server {
    fn rules(&self) -> ApiResult<Arc<RuleSet>> {
        self.rules.read().map(|rules| rules.clone()).map_err(ApiError::internal)
    }

    /// Reads the blocked addresses again.
    async fn reload_blocked(&self) -> ApiResult<()> {
        let blocked = self.database.blocked_addresses().await?;
        *self.blocked.write().map_err(ApiError::internal)? = parse_blocked(&blocked);
        Ok(())
    }

    /// Reads the stored packs again.
    async fn reload_rules(&self) -> ApiResult<()> {
        let packs = self.database.packs().await?.into_iter().map(|p| (p.name, p.content)).collect::<Vec<_>>();
        let rules = blocking(move || load_rules(&packs)).await?.map_err(ApiError::internal)?;
        *self.rules.write().map_err(ApiError::internal)? = Arc::new(rules);
        Ok(())
    }
}

fn parse_blocked(entries: &[storage::BlockedAddress]) -> HashSet<IpAddr> {
    entries.iter().filter_map(|b| b.address.parse().ok()).collect()
}

fn load_rules(packs: &[(String, String)]) -> Result<RuleSet, String> {
    RuleSet::load_with(&codeforge_core::Config::default(), packs)
        .map_err(|errors| errors.iter().map(ToString::to_string).collect::<Vec<_>>().join("\n"))
}

/// Runs work that would hold up other requests.
async fn blocking<T: Send + 'static>(work: impl FnOnce() -> T + Send + 'static) -> ApiResult<T> {
    tokio::task::spawn_blocking(work).await.map_err(ApiError::internal)
}

/// Password for a new user.
pub fn random_password() -> Result<String, String> {
    let mut bytes = [0u8; 20];
    getrandom::fill(&mut bytes).map_err(|e| e.to_string())?;
    // 32 characters that are hard to confuse; 5 bits each.
    const LETTERS: &[u8; 32] = b"abcdefghijkmnpqrstuvwxyz23456789";
    let text: Vec<char> = bytes.iter().map(|b| char::from(LETTERS[usize::from(b % 32)])).collect();
    Ok(text.chunks(5).map(|c| c.iter().collect::<String>()).collect::<Vec<_>>().join("-"))
}

#[derive(Debug, thiserror::Error)]
pub enum ServeError {
    #[error(transparent)]
    Storage(#[from] storage::StorageError),
    #[error("{0}")]
    Rules(String),
    #[error("a server without accounts may only listen on a loopback address")]
    NotLocal,
    #[error("there is no user yet; create one with `codeforge user add <name> --role admin`")]
    NoUser,
    #[error("registration needs --operator and --contact, because the privacy policy has to name who runs the server")]
    NoOperator,
    #[error("the server stopped: {0}")]
    Io(#[from] std::io::Error),
}

/// Answers requests until the process is asked to stop.
pub async fn serve(listener: TcpListener, database: Database, settings: Settings) -> Result<(), ServeError> {
    if settings.access == Access::Local && !listener.local_addr()?.ip().is_loopback() {
        return Err(ServeError::NotLocal);
    }
    if settings.access == Access::Accounts && !database.users().await?.iter().any(|u| u.role == Role::Admin) {
        return Err(ServeError::NoUser);
    }
    if settings.registration && (settings.operator.trim().is_empty() || settings.contact.trim().is_empty()) {
        return Err(ServeError::NoOperator);
    }
    let app = prepare(database, settings).await?;
    app.database.fail_interrupted().await?;
    jobs::clean_up(&app);
    if app.access == Access::Accounts {
        tokio::spawn(erase_old_data(app.clone()));
    }
    let service = router(app).into_make_service_with_connect_info::<SocketAddr>();
    axum::serve(listener, service).with_graceful_shutdown(stop_signal()).await?;
    Ok(())
}

async fn erase_old_data(app: App) {
    let mut timer = tokio::time::interval(Duration::from_secs(6 * 3600));
    loop {
        timer.tick().await;
        if let Err(e) = app.database.expire_personal_data(ADDRESS_DAYS, BLOCK_DAYS).await {
            eprintln!("error: old personal data could not be erased: {e}");
        }
        // The cause has been logged. Existing blocks stay in force.
        let _ = app.reload_blocked().await;
    }
}

async fn prepare(database: Database, settings: Settings) -> Result<App, ServeError> {
    let packs = database.packs().await?.into_iter().map(|p| (p.name, p.content)).collect::<Vec<_>>();
    let rules = load_rules(&packs).map_err(ServeError::Rules)?;
    let blocked = parse_blocked(&database.blocked_addresses().await?);
    Ok(Arc::new(Server {
        database,
        access: settings.access,
        data: settings.data,
        behind_proxy: settings.behind_proxy,
        secure: settings.secure,
        threads: settings.threads,
        registration: settings.registration,
        operator: settings.operator.trim().to_string(),
        contact: settings.contact.trim().to_string(),
        storage_limit_mb: settings.storage_limit_mb,
        rules: RwLock::new(Arc::new(rules)),
        jobs: jobs::Jobs::default(),
        limits: limits::Limits::default(),
        hashing: Semaphore::new(4),
        blocked: RwLock::new(blocked),
    }))
}

async fn stop_signal() {
    let interrupt = async {
        if tokio::signal::ctrl_c().await.is_err() {
            std::future::pending::<()>().await;
        }
    };
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        if let Ok(mut terminate) = signal(SignalKind::terminate()) {
            tokio::select! {
                _ = interrupt => {}
                _ = terminate.recv() => {}
            }
            return;
        }
    }
    interrupt.await;
}

fn router(app: App) -> Router {
    let api = Router::new()
        .route("/health", get(health))
        .route("/openapi.yaml", get(openapi))
        .route("/languages", get(languages))
        .route("/rules", get(rules::rules))
        .route("/session", get(accounts::session).post(accounts::sign_in).delete(accounts::sign_out))
        .route("/password", put(accounts::change_password))
        .route(
            "/account",
            get(accounts::own_account)
                .post(accounts::register)
                .put(accounts::change_email)
                .delete(accounts::delete_own_account),
        )
        .route("/account/export", get(accounts::export))
        .route("/account/sessions", delete(accounts::end_own_sessions))
        .route("/users", get(accounts::users).post(accounts::add_user))
        .route("/users/{uid}", get(accounts::user).put(accounts::update_user).delete(accounts::delete_user))
        .route("/users/{uid}/sessions", delete(accounts::end_user_sessions))
        .route("/users/{uid}/block", put(accounts::block_user).delete(accounts::unblock_user))
        .route("/blocked-addresses", get(accounts::blocked_addresses))
        .route("/blocked-addresses/{address}", put(accounts::block_address).delete(accounts::unblock_address))
        .route("/packs", get(rules::packs))
        .route("/packs/{name}", put(rules::save_pack).delete(rules::delete_pack))
        .route("/projects", get(projects::list).post(projects::add))
        .route("/projects/{slug}", get(projects::show).put(projects::update).delete(projects::remove))
        .route("/projects/{slug}/tokens", get(projects::tokens).post(projects::add_token))
        .route("/projects/{slug}/tokens/{id}", delete(projects::delete_token))
        .route("/projects/{slug}/reviews", get(projects::reviews))
        .route("/projects/{slug}/reviews/{fingerprint}", put(projects::accept).delete(projects::reopen))
        .route("/projects/{slug}/analyses", get(analyses::list).post(analyses::start))
        .route("/projects/{slug}/folder", post(folder::analyze).layer(DefaultBodyLimit::max(MAX_REPORT_BYTES)))
        .route("/projects/{slug}/reports", post(analyses::upload).layer(DefaultBodyLimit::max(MAX_REPORT_BYTES)))
        .route("/projects/{slug}/analyses/{id}", get(analyses::show))
        .route("/projects/{slug}/analyses/{id}/findings", get(analyses::findings))
        .route("/projects/{slug}/analyses/{id}/findings/{fingerprint}", get(analyses::finding))
        .route("/projects/{slug}/analyses/{id}/files", get(analyses::files))
        .route("/projects/{slug}/analyses/{id}/source", get(analyses::source))
        .route("/projects/{slug}/analyses/{id}/graph", get(analyses::graph))
        .route("/projects/{slug}/analyses/{id}/report", get(analyses::download))
        .fallback(async || ApiError::not_found("This address"))
        .method_not_allowed_fallback(async || ApiError::not_found("This method"))
        .layer(middleware::map_response(error::as_json));
    Router::new()
        .nest("/api/v1", api)
        .fallback(assets::serve)
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTES))
        .layer(middleware::from_fn_with_state(app.clone(), auth::guard))
        .with_state(app)
}

async fn health(axum::extract::State(app): axum::extract::State<App>) -> ApiResult<Json<Value>> {
    app.database.ping().await?;
    Ok(Json(json!({ "status": "ok", "version": env!("CARGO_PKG_VERSION") })))
}

async fn openapi() -> impl axum::response::IntoResponse {
    ([(axum::http::header::CONTENT_TYPE, "application/yaml; charset=utf-8")], OPENAPI)
}

async fn languages() -> Json<Value> {
    let describe = |language: &codeforge_core::Language| {
        let capabilities = codeforge_languages::frontend(*language).capabilities();
        json!({ "id": language.id(), "name": language.display_name(), "capabilities": capabilities })
    };
    Json(codeforge_core::Language::ALL.iter().map(describe).collect())
}
