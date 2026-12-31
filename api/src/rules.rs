//! Rules and rule packs.

use crate::App;
use crate::auth::Admin;
use crate::error::{ApiError, ApiResult};
use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use codeforge_analyzer::run_rule_tests;
use codeforge_rules::RuleInfo;
use codeforge_storage::Pack;
use serde::Deserialize;
use serde_json::{Value, json};

/// Rules that apply to analyses on this server.
pub async fn rules(State(app): State<App>) -> ApiResult<Json<Vec<RuleInfo>>> {
    let rules = app.rules()?;
    Ok(Json((0..rules.rules.len()).map(|i| rules.describe(i)).collect()))
}

pub async fn packs(State(app): State<App>, _: Admin) -> ApiResult<Json<Vec<Pack>>> {
    Ok(Json(app.database.packs().await?))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackContent {
    content: String,
}

/// Saves a pack after checking it together with all others and running its examples.
pub async fn save_pack(
    State(app): State<App>,
    _: Admin,
    Path(name): Path<String>,
    Json(pack): Json<PackContent>,
) -> ApiResult<Json<Value>> {
    let allowed = |c: char| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.');
    if name.is_empty() || name.len() > 60 || !name.chars().all(allowed) {
        return Err(ApiError::invalid("A pack name has 1 to 60 letters, digits or the characters - _ ."));
    }
    let others = app.database.packs().await?.into_iter().filter(|p| p.name != name);
    let mut packs: Vec<(String, String)> = others.map(|p| (p.name, p.content)).collect();
    packs.push((name.clone(), pack.content.clone()));
    let counts = crate::blocking(move || {
        let known: Vec<String> = {
            let without = crate::load_rules(&packs[..packs.len() - 1])?;
            without.rules.iter().map(|r| r.id.clone()).collect()
        };
        let set = crate::load_rules(&packs)?;
        let added: Vec<_> = set.rules.iter().filter(|r| !known.contains(&r.id)).collect();
        let (examples, failures) = run_rule_tests(&set, added.iter().copied());
        if failures.is_empty() {
            return Ok((added.len(), examples));
        }
        let text = |f: &codeforge_analyzer::RuleTestFailure| format!("{}, test {}: {}", f.rule, f.test, f.message);
        Err(failures.iter().map(text).collect::<Vec<_>>().join("\n"))
    });
    let (rules, examples) = counts.await?.map_err(ApiError::invalid)?;
    app.database.save_pack(&name, &pack.content).await?;
    app.reload_rules().await?;
    Ok(Json(json!({ "name": name, "rules": rules, "examples": examples })))
}

pub async fn delete_pack(State(app): State<App>, _: Admin, Path(name): Path<String>) -> ApiResult<StatusCode> {
    if !app.database.delete_pack(&name).await? {
        return Err(ApiError::not_found("This pack"));
    }
    app.reload_rules().await?;
    Ok(StatusCode::NO_CONTENT)
}
