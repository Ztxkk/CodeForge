//! Projects with their tokens and reviews.

use crate::App;
use crate::auth::{self, Access, SignedIn, Visitor};
use crate::error::{ApiError, ApiResult};
use crate::{git, jobs};
use axum::Json;
use axum::extract::{FromRequestParts, Path, State};
use axum::http::StatusCode;
use axum::http::request::Parts;
use codeforge_core::Config;
use codeforge_storage::{Analysis, Project, ProjectChange, Review, Role, Source, Token, User};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::HashMap;

/// Projects that a member can have.
const MEMBER_PROJECTS: i64 = 10;

fn manages(user: Option<&User>, project: &Project) -> bool {
    user.is_some_and(|u| u.role == Role::Admin || project.owner == Some(u.id))
}

/// Whether somebody sees a project that is not public, and the names and settings in it.
fn sees_all(user: Option<&User>, project: &Project) -> bool {
    manages(user, project) || user.is_some_and(|u| u.role == Role::Viewer)
}

/// The project named in the address, if the visitor may see it. Hidden projects look like
/// missing ones.
pub struct Visible(pub Project);

impl FromRequestParts<App> for Visible {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, app: &App) -> ApiResult<Visible> {
        let Visitor(user) = Visitor::from_request_parts(parts, app).await?;
        let project = named(parts, app).await?;
        match project {
            Some(project) if project.public || sees_all(user.as_ref(), &project) => Ok(Visible(project)),
            _ => Err(ApiError::not_found("This project")),
        }
    }
}

/// The project named in the address, for administrators and the member it belongs to.
pub struct Managed(pub Project);

impl FromRequestParts<App> for Managed {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, app: &App) -> ApiResult<Managed> {
        let SignedIn(user) = SignedIn::from_request_parts(parts, app).await?;
        match named(parts, app).await? {
            Some(project) if manages(Some(&user), &project) => Ok(Managed(project)),
            Some(project) if project.public || sees_all(Some(&user), &project) => {
                Err(ApiError::forbidden("Only the owner and administrators can do this"))
            }
            _ => Err(ApiError::not_found("This project")),
        }
    }
}

pub async fn named(parts: &mut Parts, app: &App) -> ApiResult<Option<Project>> {
    let Path(names) = Path::<HashMap<String, String>>::from_request_parts(parts, app)
        .await
        .map_err(|_| ApiError::not_found("This project"))?;
    Ok(app.database.project(names.get("slug").map_or("", String::as_str)).await?)
}

#[derive(Serialize)]
pub struct ProjectView {
    #[serde(flatten)]
    project: Project,
    latest: Option<Analysis>,
    /// What the running analysis is doing.
    progress: Option<String>,
    can_manage: bool,
    /// Name of the member it belongs to. Only for administrators and the member.
    owner: Option<String>,
}

async fn view(app: &App, mut project: Project, user: Option<&User>, list: bool) -> ApiResult<ProjectView> {
    let can_manage = manages(user, &project);
    if list || !sees_all(user, &project) {
        // Settings can name internal addresses and paths.
        project.config = String::new();
        if let Source::Directory { path } = &mut project.source {
            path.clear();
        }
    }
    let latest = app.database.latest(project.id).await?;
    let progress = app.jobs.progress(project.id);
    let owner = match project.owner {
        Some(id) if can_manage => app.database.account(id).await?.map(|a| a.name),
        _ => None,
    };
    Ok(ProjectView { project, latest, progress, can_manage, owner })
}

pub async fn list(State(app): State<App>, Visitor(user): Visitor) -> ApiResult<Json<Vec<ProjectView>>> {
    let mut views = Vec::new();
    for project in app.database.projects().await? {
        if project.public || sees_all(user.as_ref(), &project) {
            views.push(view(&app, project, user.as_ref(), true).await?);
        }
    }
    Ok(Json(views))
}

pub async fn show(
    State(app): State<App>,
    Visitor(user): Visitor,
    Visible(project): Visible,
) -> ApiResult<Json<ProjectView>> {
    Ok(Json(view(&app, project, user.as_ref(), false).await?))
}

#[derive(Deserialize)]
pub struct NewProject {
    #[serde(default)]
    slug: Option<String>,
    #[serde(flatten)]
    change: ProjectChangeFields,
}

/// `flatten` and `deny_unknown_fields` exclude each other.
#[derive(Deserialize)]
struct ProjectChangeFields {
    name: String,
    source: Source,
    #[serde(default)]
    public: bool,
    #[serde(default)]
    config: String,
}

pub async fn add(
    State(app): State<App>,
    SignedIn(user): SignedIn,
    Json(new): Json<NewProject>,
) -> ApiResult<(StatusCode, Json<Project>)> {
    let owner = match user.role {
        Role::Admin => None,
        Role::Member => Some(user.id),
        Role::Viewer => return Err(ApiError::forbidden("Only administrators can do this")),
    };
    let ProjectChangeFields { name, source, public, config } = new.change;
    let change = check(ProjectChange { name, source, public, config }, None)?;
    if let Some(owner) = owner {
        check_member_source(&change.source)?;
        if app.database.projects_of(owner).await?.len() as i64 >= MEMBER_PROJECTS {
            return Err(ApiError::conflict(format!("You can have up to {MEMBER_PROJECTS} projects. Delete one first")));
        }
    }
    let chosen = new.slug.is_some();
    let mut slug = match new.slug {
        Some(slug) if slug == slugify(&slug) && !slug.is_empty() => slug,
        Some(_) => return Err(ApiError::invalid("The short name has 1 to 60 lower-case letters, digits or hyphens")),
        None => slugify(&change.name),
    };
    if slug.is_empty() {
        return Err(ApiError::invalid("The name needs at least one letter or digit"));
    }
    if !chosen && app.database.project(&slug).await?.is_some() {
        // The name may belong to a project that the user must not know about.
        slug = format!("{}-{}", slug.get(..50).unwrap_or(&slug).trim_end_matches('-'), &auth::new_token()?[..6]);
    }
    let project = app.database.add_project(&slug, &change, owner).await?;
    Ok((StatusCode::CREATED, Json(project)))
}

pub fn slugify(name: &str) -> String {
    let mut slug = String::new();
    for c in name.to_lowercase().chars() {
        if c.is_ascii_alphanumeric() {
            slug.push(c);
        } else if !slug.is_empty() && !slug.ends_with('-') {
            slug.push('-');
        }
    }
    slug.truncate(60);
    slug.trim_end_matches('-').to_string()
}

/// Members must not make the server knock on any port of the internet.
fn check_member_source(source: &Source) -> ApiResult<()> {
    match source {
        Source::Git { url, .. } if git::check_url(url).map_err(ApiError::invalid)?.port().is_some() => {
            Err(ApiError::invalid("The repository address must not contain a port"))
        }
        _ => Ok(()),
    }
}

fn check(mut change: ProjectChange, old: Option<&Project>) -> ApiResult<ProjectChange> {
    change.name = change.name.trim().to_string();
    if change.name.is_empty() || change.name.chars().count() > 100 {
        return Err(ApiError::invalid("The name has 1 to 100 characters"));
    }
    let same_source = old.is_some_and(|p| p.source == change.source);
    match &mut change.source {
        Source::Upload | Source::Folder => {}
        // Reading any directory of the server is not for the dashboard to decide.
        Source::Directory { .. } if same_source => {}
        Source::Directory { .. } => {
            return Err(ApiError::invalid("Projects in a directory are added on the command line"));
        }
        Source::Git { url, branch } => {
            *url = git::check_url(url.trim()).map_err(ApiError::invalid)?.to_string();
            *branch = branch.take().map(|b| b.trim().to_string()).filter(|b| !b.is_empty());
            branch.as_deref().map_or(Ok(()), git::check_branch).map_err(ApiError::invalid)?;
        }
    }
    let config = Config::from_toml(&change.config, std::path::Path::new("codeforge.toml"));
    let config = config.map_err(|e| ApiError::invalid(e.to_string()))?;
    if !config.rules.packs.is_empty() {
        return Err(ApiError::invalid("Rule packs of this server apply to all projects and are not listed here"));
    }
    Ok(change)
}

pub async fn update(
    State(app): State<App>,
    Managed(project): Managed,
    Json(change): Json<ProjectChange>,
) -> ApiResult<Json<Project>> {
    let change = check(change, Some(&project))?;
    if project.owner.is_some() {
        check_member_source(&change.source)?;
    }
    app.database.update_project(project.id, &change).await?;
    let changed = app.database.project(&project.slug).await?;
    changed.map(Json).ok_or_else(|| ApiError::not_found("This project"))
}

pub async fn remove(State(app): State<App>, Managed(project): Managed) -> ApiResult<StatusCode> {
    if app.jobs.progress(project.id).is_some() {
        return Err(ApiError::conflict("An analysis of this project is running. Delete the project when it is done"));
    }
    app.database.delete_project(project.id).await?;
    jobs::remove_cache(&app, project.id);
    Ok(StatusCode::NO_CONTENT)
}

pub async fn tokens(State(app): State<App>, Managed(project): Managed) -> ApiResult<Json<Vec<Token>>> {
    Ok(Json(app.database.tokens(project.id).await?))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NewToken {
    name: String,
}

/// The only answer that contains the secret.
pub async fn add_token(
    State(app): State<App>,
    Managed(project): Managed,
    Json(new): Json<NewToken>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    if app.access == Access::Local {
        return Err(ApiError::conflict("The local dashboard needs no tokens"));
    }
    let name = new.name.trim();
    if name.is_empty() || name.chars().count() > 100 {
        return Err(ApiError::invalid("The name has 1 to 100 characters"));
    }
    let secret = format!("cf_{}", auth::new_token()?);
    let token = app.database.add_token(project.id, name, &auth::hash_token(&secret)).await?;
    Ok((StatusCode::CREATED, Json(json!({ "token": token, "secret": secret }))))
}

pub async fn delete_token(
    State(app): State<App>,
    Managed(project): Managed,
    Path((_, id)): Path<(String, i64)>,
) -> ApiResult<StatusCode> {
    match app.database.delete_token(project.id, id).await? {
        true => Ok(StatusCode::NO_CONTENT),
        false => Err(ApiError::not_found("This token")),
    }
}

/// Names of reviewers are not for everybody who can see a public project.
pub async fn reviews(
    State(app): State<App>,
    SignedIn(user): SignedIn,
    Visible(project): Visible,
) -> ApiResult<Json<Vec<Review>>> {
    if !sees_all(Some(&user), &project) {
        return Err(ApiError::forbidden("Only the owner and administrators can do this"));
    }
    Ok(Json(app.database.reviews(project.id).await?))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Acceptance {
    reason: String,
}

pub async fn accept(
    State(app): State<App>,
    SignedIn(user): SignedIn,
    Managed(project): Managed,
    Path((_, fingerprint)): Path<(String, String)>,
    Json(acceptance): Json<Acceptance>,
) -> ApiResult<StatusCode> {
    let reason = acceptance.reason.trim();
    if reason.is_empty() || reason.chars().count() > 1000 {
        return Err(ApiError::invalid("Give a reason of up to 1000 characters"));
    }
    let latest = app.database.latest(project.id).await?;
    let known = match &latest {
        Some(latest) => app.database.finding(latest.id, &fingerprint).await?.is_some(),
        None => false,
    };
    if !known {
        return Err(ApiError::not_found("This finding of the latest analysis"));
    }
    app.database.accept(project.id, &fingerprint, reason, &user.name).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn reopen(
    State(app): State<App>,
    Managed(project): Managed,
    Path((_, fingerprint)): Path<(String, String)>,
) -> ApiResult<StatusCode> {
    match app.database.reopen(project.id, &fingerprint).await? {
        true => Ok(StatusCode::NO_CONTENT),
        false => Err(ApiError::not_found("This review")),
    }
}

#[cfg(test)]
mod tests {
    use super::slugify;

    #[test]
    fn slugs_fit_into_addresses() {
        assert_eq!(slugify("  Acme / Web-Shop 2.0 "), "acme-web-shop-2-0");
        assert_eq!(slugify("日本"), "");
        assert_eq!(slugify(&"ab ".repeat(40)).len(), 59);
    }
}
