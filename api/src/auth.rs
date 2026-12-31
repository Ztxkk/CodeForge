//! Who is asking, and whether the request may come from where it comes.

use crate::accounts::blocked;
use crate::error::{ApiError, ApiResult};
use crate::limits::network;
use crate::{App, MAX_BODY_BYTES};
use argon2::password_hash::phc::PasswordHash;
use argon2::{Argon2, PasswordHasher, PasswordVerifier};
use axum::extract::{ConnectInfo, FromRequestParts, Request, State};
use axum::http::request::Parts;
use axum::http::{Extensions, HeaderMap, HeaderName, HeaderValue, Method, header};
use axum::middleware::Next;
use axum::response::Response;
use codeforge_storage::{Role, User};
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

/// The prefix makes browsers refuse a cookie that another site of the same domain has set.
pub fn cookie_name(secure: bool) -> &'static str {
    if secure { "__Host-codeforge_session" } else { "codeforge_session" }
}

pub const SESSION_SECONDS: i64 = 14 * 24 * 3600;
pub const MIN_PASSWORD: usize = 10;
/// Hashing takes time in proportion to the length.
const MAX_PASSWORD: usize = 200;

/// How requests are authenticated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    /// Users sign in. Anonymous visitors see public projects.
    Accounts,
    /// Everybody on this computer may do everything. Only for loopback addresses.
    Local,
}

/// The user of a request, if anybody is signed in.
pub struct Visitor(pub Option<User>);

/// A signed-in user.
pub struct SignedIn(pub User);

/// Proof that an administrator is asking.
pub struct Admin;

impl FromRequestParts<App> for Visitor {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, app: &App) -> ApiResult<Visitor> {
        if app.access == Access::Local {
            let user = User { id: 0, name: "local".into(), role: Role::Admin, created_at: String::new() };
            return Ok(Visitor(Some(user)));
        }
        match session_token(&parts.headers, app.secure) {
            Some(token) => Ok(Visitor(app.database.session_user(&hash_token(token)).await?)),
            None => Ok(Visitor(None)),
        }
    }
}

impl FromRequestParts<App> for SignedIn {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, app: &App) -> ApiResult<SignedIn> {
        Visitor::from_request_parts(parts, app).await?.0.map(SignedIn).ok_or_else(ApiError::sign_in)
    }
}

impl FromRequestParts<App> for Admin {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, app: &App) -> ApiResult<Admin> {
        let SignedIn(user) = SignedIn::from_request_parts(parts, app).await?;
        match user.role {
            Role::Admin => Ok(Admin),
            Role::Viewer | Role::Member => Err(ApiError::forbidden("Only administrators can do this")),
        }
    }
}

pub fn session_token(headers: &HeaderMap, secure: bool) -> Option<&str> {
    let cookies = headers.get_all(header::COOKIE).iter().filter_map(|v| v.to_str().ok());
    cookies.flat_map(|c| c.split(';')).find_map(|c| c.trim().strip_prefix(cookie_name(secure))?.strip_prefix('='))
}

pub fn bearer_token(headers: &HeaderMap) -> Option<&str> {
    headers.get(header::AUTHORIZATION)?.to_str().ok()?.strip_prefix("Bearer ").map(str::trim)
}

/// Random text with 256 bits.
pub fn new_token() -> ApiResult<String> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).map_err(ApiError::internal)?;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

/// Tokens are random, so a fast hash is enough to make a stolen database useless.
pub fn hash_token(token: &str) -> String {
    blake3::hash(token.as_bytes()).to_hex().to_string()
}

pub fn check_password(password: &str) -> Result<(), String> {
    match password.chars().count() {
        n if n < MIN_PASSWORD => Err(format!("The password needs at least {MIN_PASSWORD} characters")),
        n if n > MAX_PASSWORD => Err(format!("The password may have at most {MAX_PASSWORD} characters")),
        _ if is_common(password) => Err("This password is easy to guess. Choose another one".into()),
        _ => Ok(()),
    }
}

/// Also refuses passwords that are little more than the name of the user.
pub fn check_new_password(password: &str, name: &str) -> Result<(), String> {
    check_password(password)?;
    let rest = password.to_lowercase().replace(&name.to_lowercase(), "");
    if name.len() >= 3 && rest.chars().filter(|c| c.is_alphanumeric()).count() < 6 {
        return Err("The password must not consist of your name. Choose another one".into());
    }
    Ok(())
}

/// Long passwords that attackers try first.
const COMMON: &[&str] = &[
    "password",
    "passwort",
    "qwertyuiop",
    "qwertzuiop",
    "1q2w3e4r5t",
    "1qaz2wsx3edc",
    "iloveyou",
    "letmein",
    "welcome",
    "administrator",
    "abcdefghij",
    "asdfghjkl",
    "zaq12wsx",
    "changeme",
    "football",
    "baseball",
    "superman",
    "minecraft",
    "sunshine",
    "princess",
    "trustno1",
    "dragon",
    "monkey",
    "master",
    "hallo",
    "schatz",
    "ficken",
    "codeforge",
    "secret",
    "geheim",
    "test",
    "admin",
    "login",
    "qwerty",
    "qwertz",
    "summer",
    "winter",
    "sommer",
    "spring",
    "autumn",
    "herbst",
];

fn is_common(password: &str) -> bool {
    let lower = password.to_lowercase();
    let mut different: Vec<char> = lower.chars().collect();
    different.sort_unstable();
    different.dedup();
    let digits_only = lower.chars().all(|c| c.is_ascii_digit()) && lower.len() < 14;
    // A known word stays easy to guess with some digits or signs around it.
    let word = lower.trim_matches(|c: char| !c.is_alphabetic());
    different.len() < 5 || digits_only || COMMON.iter().any(|c| *c == lower || *c == word || word == c.repeat(2))
}

/// Slow on purpose.
pub fn hash_password(password: &str) -> Result<String, String> {
    check_password(password)?;
    let hash: PasswordHash = Argon2::default().hash_password(password.as_bytes()).map_err(|e| e.to_string())?;
    Ok(hash.to_string())
}

/// Hash that no password has.
const NOBODY: &str =
    "$argon2id$v=19$m=19456,t=2,p=1$c29tZXNhbHRzb21lc2FsdA$47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU";

/// Takes the same time whether the user exists or not.
pub fn verify_password(password: &str, hash: Option<&str>) -> bool {
    if password.chars().count() > MAX_PASSWORD {
        return false;
    }
    let Ok(parsed) = PasswordHash::new(hash.unwrap_or(NOBODY)) else { return false };
    Argon2::default().verify_password(password.as_bytes(), &parsed).is_ok() && hash.is_some()
}

/// Hashes one password at a time per permit, because each one needs 19 MB of memory.
pub async fn hash(app: &App, password: String) -> ApiResult<String> {
    let _permit = app.hashing.acquire().await.map_err(ApiError::internal)?;
    crate::blocking(move || hash_password(&password)).await?.map_err(ApiError::invalid)
}

pub async fn verify(app: &App, password: String, hash: Option<String>) -> ApiResult<bool> {
    let _permit = app.hashing.acquire().await.map_err(ApiError::internal)?;
    crate::blocking(move || verify_password(&password, hash.as_deref())).await
}

/// Address of the client. Behind a proxy it is the one that the proxy has added last.
pub struct Client(pub IpAddr);

impl FromRequestParts<App> for Client {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, app: &App) -> ApiResult<Client> {
        client(app, &parts.headers, &parts.extensions).map(Client)
    }
}

fn client(app: &App, headers: &HeaderMap, extensions: &Extensions) -> ApiResult<IpAddr> {
    let peer = extensions.get::<ConnectInfo<SocketAddr>>().map(|c| c.0.ip());
    let forwarded = || {
        let value = headers.get_all("x-forwarded-for").iter().next_back()?.to_str().ok()?;
        value.rsplit(',').next()?.trim().parse().ok()
    };
    let address = if app.behind_proxy { forwarded().or(peer) } else { peer };
    address.ok_or_else(|| ApiError::internal("the address of the client is unknown"))
}

/// Refuses blocked addresses, and visitors that send very many requests. The pages of the dashboard
/// themselves stay readable, so that a blocked visitor learns what is going on.
fn check_client(app: &App, request: &Request) -> ApiResult<()> {
    if app.access == Access::Local || !request.uri().path().starts_with("/api/") {
        return Ok(());
    }
    let address = network(client(app, request.headers(), request.extensions())?);
    if app.blocked.read().map_err(ApiError::internal)?.contains(&address) {
        return Err(blocked(app, "Your address is blocked on this server"));
    }
    match app.limits.requests.take(address)? {
        true => Ok(()),
        false => Err(ApiError::too_many("Too many requests. Try again in a minute")),
    }
}

/// Checks every request and adds security headers to every response.
pub async fn guard(State(app): State<App>, request: Request, next: Next) -> Response {
    let allowed = check_origin(&app, &request).and_then(|()| check_client(&app, &request));
    let mut response = match receive(request).await.and_then(|request| allowed.map(|()| request)) {
        Ok(request) => next.run(request).await,
        Err(e) => axum::response::IntoResponse::into_response(e),
    };
    let headers = response.headers_mut();
    for (name, value) in [
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        (header::REFERRER_POLICY, "same-origin"),
        (header::X_FRAME_OPTIONS, "DENY"),
        (HeaderName::from_static("cross-origin-opener-policy"), "same-origin"),
        (HeaderName::from_static("cross-origin-resource-policy"), "same-origin"),
        (HeaderName::from_static("permissions-policy"), "camera=(), geolocation=(), microphone=(), payment=()"),
        (
            header::CONTENT_SECURITY_POLICY,
            "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; object-src 'none'; \
             base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
        ),
    ] {
        headers.entry(name).or_insert(HeaderValue::from_static(value));
    }
    headers.entry(header::CACHE_CONTROL).or_insert(HeaderValue::from_static("no-store"));
    response
}

/// Reads small bodies before anything can refuse the request. Otherwise the connection closes while the
/// client is still sending, and the client may never see the answer.
async fn receive(request: Request) -> ApiResult<Request> {
    let length = request.headers().get(header::CONTENT_LENGTH).and_then(|l| l.to_str().ok()?.parse::<usize>().ok());
    if !length.is_some_and(|l| (1..=MAX_BODY_BYTES).contains(&l)) {
        return Ok(request);
    }
    let (parts, body) = request.into_parts();
    let bytes = tokio::time::timeout(Duration::from_secs(30), axum::body::to_bytes(body, MAX_BODY_BYTES)).await;
    match bytes {
        Ok(Ok(bytes)) => Ok(Request::from_parts(parts, bytes.into())),
        _ => Err(ApiError::invalid("The request is incomplete")),
    }
}

fn check_origin(app: &App, request: &Request) -> ApiResult<()> {
    let headers = request.headers();
    let text = |name: &str| headers.get(name).and_then(|v| v.to_str().ok());
    // HTTP/2 carries the host in the request target.
    let host = text("host").or_else(|| request.uri().authority().map(|a| a.as_str())).unwrap_or("");
    if app.access == Access::Local {
        // A foreign name that resolves to this computer, or a proxy, would open it to others.
        let name = host.rsplit_once(':').map_or(host, |(name, port)| if port.ends_with(']') { host } else { name });
        let forwarded = ["forwarded", "x-forwarded-for", "x-forwarded-host", "x-real-ip", "via"];
        if !matches!(name, "localhost" | "127.0.0.1" | "[::1]") || forwarded.iter().any(|h| headers.contains_key(*h)) {
            return Err(ApiError::forbidden(
                "The local dashboard only answers this computer. Use `codeforge serve` to host CodeForge for others.",
            ));
        }
    }
    if matches!(*request.method(), Method::GET | Method::HEAD | Method::OPTIONS) {
        return Ok(());
    }
    let same = match text("origin") {
        Some(origin) => origin.split_once("://").is_some_and(|(_, o)| o.eq_ignore_ascii_case(host)),
        // Only browsers send these headers, and only their requests can be forged by other sites.
        None => matches!(text("sec-fetch-site"), None | Some("same-origin" | "none")),
    };
    if same { Ok(()) } else { Err(ApiError::forbidden("The request comes from another site")) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn passwords_are_hashed_and_verified() {
        let hash = hash_password("correct horse").unwrap();
        assert!(hash.starts_with("$argon2id$") && hash != hash_password("correct horse").unwrap());
        assert!(verify_password("correct horse", Some(&hash)));
        assert!(!verify_password("Correct horse", Some(&hash)) && !verify_password("correct horse", None));
        assert!(hash_password("short").is_err() && hash_password(&"abcdef".repeat(40)).is_err());
    }

    #[test]
    fn passwords_that_are_easy_to_guess_are_refused() {
        for bad in
            ["password123", "Passwort2026!", "1234567890", "aaaaaaaaaaaa", "Minecraft123", "qwertyuiop", "..admin..99"]
        {
            assert!(check_password(bad).is_err(), "{bad}");
        }
        for good in ["correct horse", "minecraft server at home", "k3-Vb.92xQ"] {
            check_password(good).unwrap();
        }
        assert!(check_new_password("Mia-Mia-2026", "mia").is_err());
        check_new_password("mia likes green tea", "mia").unwrap();
    }

    #[test]
    fn the_stand_in_for_unknown_users_costs_as_much_as_a_real_hash() {
        let cost = |hash: &str| hash.split('$').take(4).map(str::to_string).collect::<Vec<_>>();
        assert_eq!(cost(NOBODY), cost(&hash_password("correct horse").unwrap()));
        assert!(PasswordHash::new(NOBODY).unwrap().hash.is_some());
    }
}
