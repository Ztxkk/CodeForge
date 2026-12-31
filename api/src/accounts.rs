//! Sessions, registration, the own account, and the administration of users and blocked addresses.

use crate::App;
use crate::auth::{self, Access, Admin, Client, SignedIn, Visitor};
use crate::error::{ApiError, ApiResult};
use crate::jobs;
use crate::limits::network;
use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::IntoResponse;
use codeforge_storage::{Account, BlockedAddress, Registration, Role, Token, User};
use serde::Deserialize;
use serde_json::{Value, json};
use std::net::IpAddr;

const PAGE: i64 = 50;
/// Names that could be mistaken for the operator or the system.
const RESERVED: &[&str] = &[
    "admin",
    "administrator",
    "root",
    "system",
    "codeforge",
    "support",
    "moderator",
    "mod",
    "owner",
    "operator",
    "security",
    "staff",
    "help",
    "local",
    "deleted",
    "anonymous",
    "null",
    "undefined",
];

/// Who is signed in, and what visitors have to know about this server.
pub async fn session(State(app): State<App>, Visitor(user): Visitor) -> Json<Value> {
    Json(json!({
        "user": user,
        "local": app.access == Access::Local,
        "version": env!("CARGO_PKG_VERSION"),
        "registration": app.registration,
        "operator": app.operator,
        "contact": app.contact,
    }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Credentials {
    name: String,
    password: String,
}

pub async fn sign_in(
    State(app): State<App>,
    Client(address): Client,
    Json(Credentials { name, password }): Json<Credentials>,
) -> ApiResult<impl IntoResponse> {
    needs_accounts(&app)?;
    let name = name.trim().to_lowercase();
    if name.chars().count() > MAX_NAME {
        return Err(ApiError::wrong_credentials());
    }
    let slow_down = || ApiError::too_many("Too many failed attempts. Try again in 15 minutes");
    if !app.limits.sign_ins.take(network(address))? {
        return Err(slow_down());
    }
    let found = app.database.user(&name).await?;
    if !app.limits.names.take(name.clone())? {
        // Guessing from many addresses must not lock out the user, who comes from a known one.
        let known = match &found {
            Some((user, _)) => app.database.account(user.id).await?.and_then(|a| a.last_ip),
            None => None,
        };
        if known.and_then(|k| k.parse().ok()).map(network) != Some(network(address)) {
            return Err(slow_down());
        }
    }
    let hash = found.as_ref().map(|(_, hash)| hash.clone());
    let valid = auth::verify(&app, password, hash).await?;
    let Some((user, _)) = found.filter(|_| valid) else { return Err(ApiError::wrong_credentials()) };
    // Only this attempt: signing in to an own account must not allow more guesses for others.
    app.limits.sign_ins.give_back(&network(address))?;
    app.limits.names.forget(&name)?;
    let account = app.database.account(user.id).await?.ok_or_else(ApiError::wrong_credentials)?;
    if account.blocked_at.is_some() {
        return Err(blocked(&app, "This account is blocked"));
    }
    let cookie = begin_session(&app, user.id, address).await?;
    Ok(([(header::SET_COOKIE, cookie)], Json(json!({ "user": user }))))
}

fn needs_accounts(app: &App) -> ApiResult<()> {
    match app.access {
        Access::Accounts => Ok(()),
        Access::Local => Err(ApiError::conflict("The local dashboard has no accounts")),
    }
}

pub fn blocked(app: &App, what: &str) -> ApiError {
    let contact = if app.contact.is_empty() { "the operator of this server" } else { &app.contact };
    ApiError::blocked(format!("{what}. If you think this is a mistake, contact {contact}"))
}

/// Returns the cookie of a new session.
async fn begin_session(app: &App, user: i64, address: IpAddr) -> ApiResult<String> {
    let token = auth::new_token()?;
    let address = address.to_canonical().to_string();
    app.database.start_session(user, &auth::hash_token(&token), auth::SESSION_SECONDS, &address).await?;
    Ok(cookie(app, &token, auth::SESSION_SECONDS))
}

fn cookie(app: &App, token: &str, seconds: i64) -> String {
    let secure = if app.secure { "; Secure" } else { "" };
    let name = auth::cookie_name(app.secure);
    format!("{name}={token}; Path=/; Max-Age={seconds}; HttpOnly; SameSite=Strict{secure}")
}

pub async fn sign_out(State(app): State<App>, headers: HeaderMap) -> ApiResult<impl IntoResponse> {
    if let Some(token) = auth::session_token(&headers, app.secure) {
        app.database.end_session(&auth::hash_token(token)).await?;
    }
    Ok(signed_out(&app))
}

fn signed_out(app: &App) -> impl IntoResponse + use<> {
    (StatusCode::NO_CONTENT, [(header::SET_COOKIE, cookie(app, "", 0))])
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NewAccount {
    name: String,
    #[serde(default)]
    email: String,
    password: String,
    accept_terms: bool,
}

/// Creates an account for the visitor and signs in.
pub async fn register(
    State(app): State<App>,
    Client(address): Client,
    Json(new): Json<NewAccount>,
) -> ApiResult<impl IntoResponse> {
    needs_accounts(&app)?;
    if !app.registration {
        return Err(ApiError::forbidden("This server does not offer registration. An administrator can add you"));
    }
    let later = |when: &str| ApiError::too_many(format!("Too many registrations. Try again {when}"));
    if !app.limits.registration_attempts.take(network(address))? {
        return Err(later("in an hour"));
    }
    if !new.accept_terms {
        return Err(ApiError::invalid("An account needs your agreement to the terms of use"));
    }
    let name = new.name.trim().to_string();
    check_new_name(&name, &app.operator).map_err(ApiError::invalid)?;
    let email = check_email(&new.email).map_err(ApiError::invalid)?;
    auth::check_new_password(&new.password, &name).map_err(ApiError::invalid)?;
    if app.database.user(&name).await?.is_some() {
        return Err(ApiError::conflict("This name is taken"));
    }
    if !app.limits.registrations.take(network(address))? || !app.limits.all_registrations.take(())? {
        return Err(later("tomorrow"));
    }
    let password_hash = auth::hash(&app, new.password).await?;
    let address_text = address.to_canonical().to_string();
    let id = app.database.register(&Registration { name, email, password_hash, address: address_text }).await?;
    let cookie = begin_session(&app, id, address).await?;
    Ok((StatusCode::CREATED, [(header::SET_COOKIE, cookie)]))
}

const MAX_NAME: usize = 60;

/// Rules for all user names. ASCII only, because other alphabets have letters that look the same.
pub fn check_user_name(name: &str) -> Result<(), String> {
    let allowed = |c: char| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '@');
    if name.is_empty() || name.len() > MAX_NAME || !name.chars().all(allowed) {
        return Err("A user name has 1 to 60 letters, digits or the characters - _ . @".into());
    }
    Ok(())
}

/// Stricter rules for people who choose their own name.
fn check_new_name(name: &str, operator: &str) -> Result<(), String> {
    let allowed = |c: char| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.');
    if !(3..=30).contains(&name.len()) || !name.chars().all(allowed) || !name.starts_with(char::is_alphanumeric) {
        return Err(
            "A user name has 3 to 30 letters, digits or the characters - _ . and starts with a letter or digit".into(),
        );
    }
    let plain: String = name.to_lowercase().chars().filter(char::is_ascii_alphanumeric).collect();
    if RESERVED.contains(&plain.as_str()) || name.eq_ignore_ascii_case(operator) {
        return Err("This name is reserved. Choose another one".into());
    }
    Ok(())
}

/// An empty text means no address.
fn check_email(text: &str) -> Result<Option<String>, String> {
    let text = text.trim();
    if text.is_empty() {
        return Ok(None);
    }
    let valid = text.len() <= 254
        && !text.chars().any(|c| c.is_whitespace() || c.is_control() || matches!(c, '<' | '>' | '"' | ',' | ';'))
        && text.split_once('@').is_some_and(|(user, host)| {
            !user.is_empty() && host.contains('.') && !host.contains('@') && host.split('.').all(|p| !p.is_empty())
        });
    if valid { Ok(Some(text.to_string())) } else { Err("This is not an email address".into()) }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PasswordChange {
    current: String,
    new: String,
}

/// Ends all sessions of the user, including this one.
pub async fn change_password(
    State(app): State<App>,
    SignedIn(user): SignedIn,
    Client(address): Client,
    Json(change): Json<PasswordChange>,
) -> ApiResult<StatusCode> {
    confirm(&app, &user, address, change.current).await?;
    set_password(&app, user.id, &user.name, change.new).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Checks the password again before something that a stolen session must not be able to do.
async fn confirm(app: &App, user: &User, address: IpAddr, password: String) -> ApiResult<()> {
    needs_accounts(app)?;
    let (_, hash) = app.database.user(&user.name).await?.ok_or_else(ApiError::sign_in)?;
    if !app.limits.sign_ins.take(network(address))? {
        return Err(ApiError::too_many("Too many failed attempts. Try again in 15 minutes"));
    }
    if !auth::verify(app, password, Some(hash)).await? {
        return Err(ApiError::invalid("The current password is wrong"));
    }
    app.limits.sign_ins.give_back(&network(address))
}

async fn set_password(app: &App, user: i64, name: &str, password: String) -> ApiResult<()> {
    auth::check_new_password(&password, name).map_err(ApiError::invalid)?;
    let hash = auth::hash(app, password).await?;
    Ok(app.database.set_password(user, &hash).await?)
}

async fn existing(app: &App, uid: i64) -> ApiResult<Account> {
    app.database.account(uid).await?.ok_or_else(|| ApiError::not_found("This user"))
}

/// Everything that is stored about the visitor.
pub async fn own_account(State(app): State<App>, SignedIn(user): SignedIn) -> ApiResult<Json<Account>> {
    needs_accounts(&app)?;
    Ok(Json(existing(&app, user.id).await?))
}

/// The own data as a file, together with the own projects.
pub async fn export(State(app): State<App>, SignedIn(user): SignedIn) -> ApiResult<impl IntoResponse> {
    needs_accounts(&app)?;
    let mut projects = Vec::new();
    for project in app.database.projects_of(user.id).await? {
        let tokens: Vec<Token> = app.database.tokens(project.id).await?;
        let reviews = app.database.reviews(project.id).await?;
        let analyses = app.database.analyses(project.id, 500).await?;
        projects.push(json!({ "project": project, "tokens": tokens, "reviews": reviews, "analyses": analyses }));
    }
    let data = json!({ "account": existing(&app, user.id).await?, "projects": projects });
    let text = serde_json::to_string_pretty(&data).map_err(ApiError::internal)?;
    let name = "attachment; filename=\"codeforge-account.json\"";
    Ok(([(header::CONTENT_TYPE, "application/json"), (header::CONTENT_DISPOSITION, name)], text))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EmailChange {
    email: String,
    password: String,
}

pub async fn change_email(
    State(app): State<App>,
    SignedIn(user): SignedIn,
    Client(address): Client,
    Json(change): Json<EmailChange>,
) -> ApiResult<StatusCode> {
    let email = check_email(&change.email).map_err(ApiError::invalid)?;
    confirm(&app, &user, address, change.password).await?;
    app.database.update_account(user.id, &user.name, email.as_deref()).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Signs out everywhere, also here.
pub async fn end_own_sessions(State(app): State<App>, SignedIn(user): SignedIn) -> ApiResult<impl IntoResponse> {
    needs_accounts(&app)?;
    app.database.end_sessions(user.id).await?;
    Ok(signed_out(&app))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Confirmation {
    password: String,
}

pub async fn delete_own_account(
    State(app): State<App>,
    SignedIn(user): SignedIn,
    Client(address): Client,
    Json(confirmation): Json<Confirmation>,
) -> ApiResult<impl IntoResponse> {
    confirm(&app, &user, address, confirmation.password).await?;
    erase(&app, user.id).await?;
    Ok(signed_out(&app))
}

/// Deletes a user with all projects, their results and their files.
async fn erase(app: &App, uid: i64) -> ApiResult<()> {
    let projects = app.database.projects_of(uid).await?;
    if projects.iter().any(|p| app.jobs.progress(p.id).is_some()) {
        return Err(ApiError::conflict("An analysis of this user is running. Try again when it is done"));
    }
    if !app.database.delete_user(uid).await? {
        return Err(ApiError::conflict("The last administrator cannot be deleted"));
    }
    for project in projects {
        jobs::remove_cache(app, project.id);
    }
    Ok(())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UserQuery {
    #[serde(default)]
    q: String,
    #[serde(default)]
    offset: i64,
}

pub async fn users(State(app): State<App>, _: Admin, Query(query): Query<UserQuery>) -> ApiResult<Json<Value>> {
    let (total, users) = app.database.accounts(&query.q, query.offset.max(0), PAGE).await?;
    Ok(Json(json!({ "total": total, "users": users })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NewUser {
    name: String,
    password: String,
    role: Role,
}

pub async fn add_user(State(app): State<App>, _: Admin, Json(new): Json<NewUser>) -> ApiResult<StatusCode> {
    check_user_name(&new.name).map_err(ApiError::invalid)?;
    auth::check_new_password(&new.password, &new.name).map_err(ApiError::invalid)?;
    let hash = auth::hash(&app, new.password).await?;
    app.database.add_user(&new.name, &hash, new.role).await?;
    Ok(StatusCode::CREATED)
}

pub async fn user(State(app): State<App>, _: Admin, Path(uid): Path<i64>) -> ApiResult<Json<Account>> {
    Ok(Json(existing(&app, uid).await?))
}

/// Absent fields stay as they are.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UserChange {
    name: Option<String>,
    email: Option<String>,
    role: Option<Role>,
    password: Option<String>,
}

pub async fn update_user(
    State(app): State<App>,
    _: Admin,
    Path(uid): Path<i64>,
    Json(change): Json<UserChange>,
) -> ApiResult<StatusCode> {
    let account = existing(&app, uid).await?;
    let name = change.name.map_or(account.name, |n| n.trim().to_string());
    check_user_name(&name).map_err(ApiError::invalid)?;
    let email = match change.email {
        Some(email) => check_email(&email).map_err(ApiError::invalid)?,
        None => account.email,
    };
    if let Some(password) = &change.password {
        auth::check_new_password(password, &name).map_err(ApiError::invalid)?;
    }
    if change.role == Some(Role::Admin) && account.blocked_at.is_some() {
        return Err(ApiError::conflict("Unblock this user first"));
    }
    if let Some(role) = change.role
        && !app.database.set_role(uid, role).await?
    {
        return Err(ApiError::conflict("The last administrator has to stay one"));
    }
    app.database.update_account(uid, &name, email.as_deref()).await?;
    if let Some(password) = change.password {
        set_password(&app, uid, &name, password).await?;
        app.limits.names.forget(&name.to_lowercase())?;
    }
    Ok(StatusCode::NO_CONTENT)
}

pub async fn delete_user(State(app): State<App>, _: Admin, Path(uid): Path<i64>) -> ApiResult<StatusCode> {
    existing(&app, uid).await?;
    erase(&app, uid).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn end_user_sessions(State(app): State<App>, _: Admin, Path(uid): Path<i64>) -> ApiResult<StatusCode> {
    existing(&app, uid).await?;
    app.database.end_sessions(uid).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Reason {
    reason: String,
}

impl Reason {
    fn check(self) -> ApiResult<String> {
        let reason = self.reason.trim().to_string();
        match reason.chars().count() {
            1..=500 => Ok(reason),
            _ => Err(ApiError::invalid("Give a reason of up to 500 characters")),
        }
    }
}

pub async fn block_user(
    State(app): State<App>,
    _: Admin,
    Path(uid): Path<i64>,
    Json(reason): Json<Reason>,
) -> ApiResult<StatusCode> {
    let reason = reason.check()?;
    if existing(&app, uid).await?.role == Role::Admin {
        return Err(ApiError::conflict("Administrators cannot be blocked. Change the role first"));
    }
    app.database.block_user(uid, &reason).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn unblock_user(State(app): State<App>, _: Admin, Path(uid): Path<i64>) -> ApiResult<StatusCode> {
    existing(&app, uid).await?;
    app.database.unblock_user(uid).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn blocked_addresses(State(app): State<App>, _: Admin) -> ApiResult<Json<Vec<BlockedAddress>>> {
    Ok(Json(app.database.blocked_addresses().await?))
}

fn parse_address(text: &str) -> ApiResult<IpAddr> {
    let address = text.trim().parse().map_err(|_| ApiError::invalid("This is not an IP address"))?;
    Ok(network(address))
}

/// Blocks an IPv4 address, or the /64 network of an IPv6 address.
pub async fn block_address(
    State(app): State<App>,
    _: Admin,
    Client(own): Client,
    Path(address): Path<String>,
    Json(reason): Json<Reason>,
) -> ApiResult<StatusCode> {
    let (address, reason) = (parse_address(&address)?, reason.check()?);
    if address == network(own) {
        return Err(ApiError::conflict("This is your own address. You would lock yourself out"));
    }
    if address.is_loopback() || address.is_unspecified() {
        return Err(ApiError::invalid("This address belongs to the server"));
    }
    app.database.block_address(&address.to_string(), &reason).await?;
    app.reload_blocked().await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn unblock_address(State(app): State<App>, _: Admin, Path(address): Path<String>) -> ApiResult<StatusCode> {
    if !app.database.unblock_address(&parse_address(&address)?.to_string()).await? {
        return Err(ApiError::not_found("This block"));
    }
    app.reload_blocked().await?;
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_cannot_pretend_to_be_somebody_else() {
        for good in ["mia", "Mia-2.0_x", "administration"] {
            check_new_name(good, "ZTXk").unwrap();
        }
        for bad in ["ab", "Admin", "a.d-m_in", "ztxk", "аdmin", "a b", "-mia", "mia@x", &"x".repeat(31), "<b>x</b>"] {
            assert!(check_new_name(bad, "ZTXk").is_err(), "{bad}");
        }
    }

    #[test]
    fn email_addresses_are_optional_but_have_the_right_form() {
        assert_eq!(check_email("  ").unwrap(), None);
        assert_eq!(check_email(" a.b+c@example.com ").unwrap().as_deref(), Some("a.b+c@example.com"));
        for bad in ["a", "a@b", "@b.c", "a@b..c", "a@b@c.d", "a b@c.d", "a@b.c\r\nBcc: x@y.z", "<a@b.c>"] {
            assert!(check_email(bad).is_err(), "{bad}");
        }
    }
}
