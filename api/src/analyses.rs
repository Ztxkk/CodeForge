//! Analyses and the contents of their reports.

use crate::App;
use crate::auth;
use crate::error::{ApiError, ApiResult};
use crate::jobs;
use crate::projects::{Managed, Visible, named};
use axum::Json;
use axum::body::Bytes;
use axum::extract::{FromRequestParts, Path, Query, State};
use axum::http::request::Parts;
use axum::http::{StatusCode, header};
use axum::response::IntoResponse;
use codeforge_analyzer::{DependencyGraph, REPORT_SCHEMA, Report};
use codeforge_core::{Finding, Language};
use codeforge_languages::{HighlightKind, highlight};
use codeforge_reporting::Format;
use codeforge_storage::{Analysis, FileEntry, Filter, Findings, Project, Sort, State as FindingState};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::str::FromStr;

const MAX_HISTORY: i64 = 200;
const MAX_PAGE: i64 = 200;
const MAX_DIAGNOSTICS: usize = 200;

/// An analysis named in the address by its number or as `latest`, with stored details.
pub struct Detailed {
    project: Project,
    analysis: Analysis,
}

impl FromRequestParts<App> for Detailed {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, app: &App) -> ApiResult<Detailed> {
        let Visible(project) = Visible::from_request_parts(parts, app).await?;
        let missing = || ApiError::not_found("This analysis");
        let Path(names) =
            Path::<HashMap<String, String>>::from_request_parts(parts, app).await.map_err(|_| missing())?;
        let analysis = match names.get("id").map(String::as_str) {
            Some("latest") => app.database.latest(project.id).await?,
            Some(id) => app.database.analysis(project.id, id.parse().map_err(|_| missing())?).await?,
            None => None,
        };
        let analysis = analysis.ok_or_else(missing)?;
        if !analysis.detailed {
            return Err(ApiError::not_found("The report of this analysis"));
        }
        Ok(Detailed { project, analysis })
    }
}

pub async fn list(State(app): State<App>, Visible(project): Visible) -> ApiResult<Json<Vec<Analysis>>> {
    Ok(Json(app.database.analyses(project.id, MAX_HISTORY).await?))
}

pub async fn start(State(app): State<App>, Managed(project): Managed) -> ApiResult<(StatusCode, Json<Value>)> {
    let id = jobs::start(&app, project, None).await?;
    Ok((StatusCode::ACCEPTED, Json(json!({ "id": id }))))
}

#[derive(Deserialize)]
pub struct UploadQuery {
    revision: Option<String>,
}

/// Reports of members. The limit for all others is that of the route.
const MEMBER_REPORT_BYTES: u64 = 16 * 1024 * 1024;

/// The project of an upload: chosen by a token, or by somebody who manages it.
pub struct Uploader(Project);

impl FromRequestParts<App> for Uploader {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, app: &App) -> ApiResult<Uploader> {
        let Some(token) = auth::bearer_token(&parts.headers) else {
            let Managed(project) = Managed::from_request_parts(parts, app).await?;
            return Uploader::admit(project, parts, app).await;
        };
        let allowed = app.database.token_project(&auth::hash_token(token)).await?;
        match named(parts, app).await? {
            Some(project) if allowed == Some(project.id) => Uploader::admit(project, parts, app).await,
            _ => Err(ApiError::forbidden("The token is not valid for this project")),
        }
    }
}

impl Uploader {
    /// Checks the limits for members before the server reads the report.
    async fn admit(project: Project, parts: &Parts, app: &App) -> ApiResult<Uploader> {
        if let Some(owner) = project.owner {
            let length = parts.headers.get(header::CONTENT_LENGTH).and_then(|l| l.to_str().ok()?.parse::<u64>().ok());
            if length.is_none_or(|l| l > MEMBER_REPORT_BYTES) {
                return Err(ApiError::too_large(
                    "A report may have up to 16 MB, and the request has to state its size",
                ));
            }
            jobs::check_storage(app).await?;
            if !app.limits.uploads.take(owner)? {
                return Err(ApiError::too_many("Many reports have arrived for your projects. Try again in an hour"));
            }
        }
        Ok(Uploader(project))
    }
}

pub async fn upload(
    State(app): State<App>,
    Uploader(project): Uploader,
    Query(query): Query<UploadQuery>,
    body: Bytes,
) -> ApiResult<(StatusCode, Json<Value>)> {
    if query.revision.as_ref().is_some_and(|r| r.len() > 100) {
        return Err(ApiError::invalid("The revision has at most 100 characters"));
    }
    let report: Report = serde_json::from_slice(&body)
        .map_err(|e| ApiError::invalid(format!("This is not a JSON report of CodeForge: {e}")))?;
    if report.schema_version != REPORT_SCHEMA {
        return Err(ApiError::invalid(format!(
            "The report has schema version {}, but this server reads version {REPORT_SCHEMA}",
            report.schema_version
        )));
    }
    let id = app.database.add_report(project.id, report, query.revision).await?;
    let analysis = app.database.analysis(project.id, id).await?.ok_or_else(|| ApiError::not_found("This analysis"))?;
    let gate = analysis.overview.map(|o| o.gate.passed);
    Ok((StatusCode::CREATED, Json(json!({ "id": id, "gate_passed": gate }))))
}

/// Report without findings, files and graph.
pub async fn show(State(app): State<App>, detailed: Detailed) -> ApiResult<Json<Value>> {
    let mut report = frame(&app, detailed.analysis.id).await?;
    let graph = std::mem::take(&mut report.dependency_graph);
    let remarks = report.diagnostics.len();
    report.diagnostics.truncate(MAX_DIAGNOSTICS);
    if let Some(comparison) = &mut report.comparison {
        comparison.fixed.truncate(MAX_DIAGNOSTICS);
    }
    Ok(Json(json!({
        "analysis": detailed.analysis,
        "report": report,
        "diagnostics_total": remarks,
        "graph_size": { "nodes": graph.nodes.len(), "edges": graph.edges.len(), "cycles": graph.cycles.len() },
    })))
}

async fn frame(app: &App, analysis: i64) -> ApiResult<Report> {
    app.database.report_frame(analysis).await?.ok_or_else(|| ApiError::not_found("The report of this analysis"))
}

/// Several values of one parameter are separated by commas.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FindingQuery {
    #[serde(default)]
    state: FindingState,
    #[serde(default)]
    severity: String,
    #[serde(default)]
    domain: String,
    #[serde(default)]
    category: String,
    #[serde(default)]
    assessment: String,
    #[serde(default)]
    language: String,
    #[serde(default)]
    rule: String,
    path: Option<String>,
    #[serde(default)]
    q: String,
    #[serde(default)]
    sort: Sort,
    #[serde(default)]
    offset: i64,
    #[serde(default = "default_limit")]
    limit: i64,
}

fn default_limit() -> i64 {
    50
}

fn values<T: FromStr>(text: &str) -> ApiResult<Vec<T>>
where
    T::Err: std::fmt::Display,
{
    let values = text.split(',').map(str::trim).filter(|v| !v.is_empty()).take(100);
    values.map(|v| v.parse().map_err(|e: T::Err| ApiError::invalid(e.to_string()))).collect()
}

pub async fn findings(
    State(app): State<App>,
    detailed: Detailed,
    Query(query): Query<FindingQuery>,
) -> ApiResult<Json<Findings>> {
    let filter = Filter {
        state: query.state,
        severity: values(&query.severity)?,
        domain: values(&query.domain)?,
        category: values(&query.category)?,
        assessment: values(&query.assessment)?,
        language: values(&query.language)?,
        rule: values(&query.rule)?,
        path: query.path,
        text: query.q,
        sort: query.sort,
    };
    let (offset, limit) = (query.offset.max(0), query.limit.clamp(1, MAX_PAGE));
    Ok(Json(app.database.findings(detailed.analysis.id, &filter, offset, limit).await?))
}

pub async fn finding(
    State(app): State<App>,
    detailed: Detailed,
    Path((_, _, fingerprint)): Path<(String, String, String)>,
) -> ApiResult<Json<Finding>> {
    let finding = app.database.finding(detailed.analysis.id, &fingerprint).await?;
    finding.map(Json).ok_or_else(|| ApiError::not_found("This finding"))
}

pub async fn files(State(app): State<App>, detailed: Detailed) -> ApiResult<Json<Vec<FileEntry>>> {
    Ok(Json(app.database.files(detailed.analysis.id).await?))
}

pub async fn graph(State(app): State<App>, detailed: Detailed) -> ApiResult<Json<DependencyGraph>> {
    Ok(Json(frame(&app, detailed.analysis.id).await?.dependency_graph))
}

#[derive(Deserialize)]
pub struct SourceQuery {
    path: String,
}

#[derive(Serialize)]
pub struct SourceView {
    path: String,
    language: Option<Language>,
    /// Lines of pieces with their highlighting. Absent when the text is not stored.
    lines: Option<Vec<Vec<Piece>>>,
    findings: Vec<Finding>,
}

#[derive(Serialize)]
pub struct Piece(String, Option<HighlightKind>);

pub async fn source(
    State(app): State<App>,
    detailed: Detailed,
    Query(query): Query<SourceQuery>,
) -> ApiResult<Json<SourceView>> {
    let id = detailed.analysis.id;
    let findings = app.database.findings_in(id, &query.path).await?;
    let source = app.database.source(id, &query.path).await?;
    let language = Language::from_path(std::path::Path::new(&query.path));
    let lines = match source {
        Some(source) => Some(crate::blocking(move || pieces(language, &source.path, &source.text)).await?),
        None if findings.is_empty() => return Err(ApiError::not_found("This file")),
        None => None,
    };
    Ok(Json(SourceView { path: query.path, language, lines, findings }))
}

fn pieces(language: Option<Language>, path: &str, text: &str) -> Vec<Vec<Piece>> {
    let ranges = language.map(|l| highlight(l, path, text)).unwrap_or_default();
    let mut lines = vec![Vec::new()];
    let mut add = |text: &str, kind: Option<HighlightKind>| {
        for (i, part) in text.split('\n').enumerate() {
            if i > 0 {
                lines.push(Vec::new());
            }
            let part = part.strip_suffix('\r').unwrap_or(part);
            if let Some(line) = lines.last_mut().filter(|_| !part.is_empty()) {
                line.push(Piece(part.to_string(), kind));
            }
        }
    };
    let mut from = 0;
    for (start, end, kind) in ranges {
        let (start, end) = (start as usize, end as usize);
        if start < from {
            continue;
        }
        add(&text[from..start], None);
        add(&text[start..end], Some(kind));
        from = end;
    }
    add(&text[from..], None);
    if text.ends_with('\n') {
        lines.pop();
    }
    lines
}

#[derive(Deserialize)]
pub struct DownloadQuery {
    format: String,
}

pub async fn download(
    State(app): State<App>,
    detailed: Detailed,
    Query(query): Query<DownloadQuery>,
) -> ApiResult<impl IntoResponse> {
    let format: Format = query.format.parse().map_err(ApiError::invalid)?;
    let report = app.database.report(detailed.analysis.id).await?;
    let report = report.ok_or_else(|| ApiError::not_found("The report of this analysis"))?;
    let text = crate::blocking(move || codeforge_reporting::render(&report, format)).await?;
    let extension = if format == Format::Markdown { "md" } else { format.id() };
    let name = format!("attachment; filename=\"{}-{}.{extension}\"", detailed.project.slug, detailed.analysis.id);
    Ok(([(header::CONTENT_TYPE, format.media_type().to_string()), (header::CONTENT_DISPOSITION, name)], text))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn highlighted_lines_add_up_to_the_source() {
        let text = "/* a\n b */\r\nlet x = \"ü\";\n\nx\n";
        let lines = pieces(Some(Language::JavaScript), "a.js", text);
        let plain: Vec<String> = lines.iter().map(|l| l.iter().map(|p| p.0.as_str()).collect()).collect();
        assert_eq!(plain, ["/* a", " b */", "let x = \"ü\";", "", "x"]);
        assert_eq!(lines[1][0].1, Some(HighlightKind::Comment));
        assert_eq!(lines[2][0].1, Some(HighlightKind::Keyword));
        assert!(pieces(None, "x", "").is_empty() || pieces(None, "x", "")[0].is_empty());
    }
}
