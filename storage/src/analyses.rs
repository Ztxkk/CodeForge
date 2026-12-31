//! Analyses of a project and the contents of their reports.

use crate::{Database, Result, Statement, StorageError, Value, flag, from_json, insert_all, now, to_json};
use codeforge_analyzer::{AnalysisInfo, FileReport, Gate, Ratings, Report, SourceText, Summary};
use codeforge_core::{Assessment, Category, Confidence, Domain, Finding, Language, Severity};
use serde::{Deserialize, Serialize};
use sqlx::any::AnyRow;
use sqlx::{AnyConnection, Row};
use std::collections::{BTreeMap, BTreeSet, HashMap};

/// Findings, files and the report are kept for this many analyses of a project.
pub const KEEP_DETAILS: i64 = 10;
/// Figures for trends are kept for this many analyses.
const KEEP_HISTORY: i64 = 500;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    Queued,
    Running,
    Done,
    Failed,
}

impl Status {
    fn id(self) -> &'static str {
        match self {
            Status::Queued => "queued",
            Status::Running => "running",
            Status::Done => "done",
            Status::Failed => "failed",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Analysis {
    pub id: i64,
    pub status: Status,
    pub created_at: String,
    /// Commit that was analysed, if known.
    pub revision: Option<String>,
    pub error: Option<String>,
    pub overview: Option<Overview>,
    /// Whether findings and files are still stored.
    pub detailed: bool,
}

/// Figures of an analysis that are kept for trends.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Overview {
    pub analysis: AnalysisInfo,
    pub summary: Summary,
    pub ratings: Ratings,
    pub gate: Gate,
    pub languages: Vec<codeforge_analyzer::LanguageStats>,
    /// New and fixed findings since the analysis this one is compared with.
    pub changes: Option<(u32, u32)>,
}

impl Overview {
    fn of(report: &Report) -> Overview {
        Overview {
            analysis: report.analysis.clone(),
            summary: report.summary.clone(),
            ratings: report.ratings,
            gate: report.gate.clone(),
            languages: report.project.languages.clone(),
            changes: report.comparison.as_ref().map(|c| (c.new.len() as u32, c.fixed.len() as u32)),
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum State {
    #[default]
    Open,
    /// Open and absent from the analysis before.
    New,
    Suppressed,
    All,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Sort {
    /// Most severe first.
    #[default]
    Severity,
    Location,
    Rule,
}

/// Selects findings. An empty list does not restrict.
#[derive(Debug, Clone, Default)]
pub struct Filter {
    pub state: State,
    pub severity: Vec<Severity>,
    pub domain: Vec<Domain>,
    pub category: Vec<Category>,
    pub assessment: Vec<Assessment>,
    pub language: Vec<Language>,
    pub rule: Vec<String>,
    /// A file, or a directory with everything below it.
    pub path: Option<String>,
    /// Words that all have to occur in path, title, rule or message.
    pub text: String,
    pub sort: Sort,
}

#[derive(Debug, Clone, Serialize)]
pub struct FindingRow {
    pub fingerprint: String,
    pub rule_id: String,
    pub title: String,
    pub message: String,
    pub severity: Severity,
    pub confidence: Confidence,
    pub assessment: String,
    pub domain: String,
    pub category: String,
    pub path: String,
    pub line: i64,
    pub open: bool,
    pub new: bool,
}

/// Number of findings per value. Each facet ignores its own part of the filter, so that the
/// alternatives to the current choice stay visible.
#[derive(Debug, Clone, Default, Serialize)]
pub struct Facets {
    pub severity: BTreeMap<String, i64>,
    pub domain: BTreeMap<String, i64>,
    pub category: BTreeMap<String, i64>,
    pub language: BTreeMap<String, i64>,
    pub rule: BTreeMap<String, i64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Findings {
    pub total: i64,
    pub findings: Vec<FindingRow>,
    pub facets: Facets,
}

#[derive(Debug, Clone, Serialize)]
pub struct FileEntry {
    #[serde(flatten)]
    pub report: FileReport,
    pub has_source: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Facet {
    Severity,
    Domain,
    Category,
    Language,
    Rule,
}

impl Filter {
    fn condition(&self, analysis: i64, without: Option<Facet>) -> Statement {
        let mut s = Statement::new("analysis_id = ");
        s.value(analysis);
        match self.state {
            State::Open => s.push(" AND is_open = 1"),
            State::New => s.push(" AND is_open = 1 AND is_new = 1"),
            State::Suppressed => s.push(" AND is_open = 0"),
            State::All => &mut s,
        };
        let texts = |ids: Vec<&str>| ids.into_iter().map(Value::from).collect::<Vec<_>>();
        let lists = [
            (Some(Facet::Severity), "severity", self.severity.iter().map(|s| Value::Int(*s as i64)).collect()),
            (Some(Facet::Domain), "domain", texts(self.domain.iter().map(|d| d.id()).collect())),
            (Some(Facet::Category), "category", texts(self.category.iter().map(|c| c.id()).collect())),
            (Some(Facet::Language), "language", texts(self.language.iter().map(|l| l.id()).collect())),
            (Some(Facet::Rule), "rule_id", texts(self.rule.iter().map(String::as_str).collect())),
            (None, "assessment", texts(self.assessment.iter().map(|a| a.id()).collect())),
        ];
        for (facet, column, values) in lists {
            if values.is_empty() || (facet.is_some() && facet == without) {
                continue;
            }
            s.push(" AND ").push(column).push(" IN (");
            for (i, value) in values.into_iter().enumerate() {
                if i > 0 {
                    s.push(", ");
                }
                s.value(value);
            }
            s.push(")");
        }
        if let Some(path) = self.path.as_deref().map(|p| p.trim_end_matches('/')).filter(|p| !p.is_empty()) {
            s.push(" AND (path = ").value(path);
            s.push(" OR path LIKE ").value(format!("{}/%", escape_like(path))).push(" ESCAPE '\\')");
        }
        for word in self.text.split_whitespace().take(8) {
            s.push(" AND LOWER(path || ' ' || title || ' ' || rule_id || ' ' || message) LIKE ")
                .value(format!("%{}%", escape_like(&word.to_lowercase())))
                .push(" ESCAPE '\\'");
        }
        s
    }
}

fn escape_like(text: &str) -> String {
    text.replace('\\', "\\\\").replace('%', "\\%").replace('_', "\\_")
}

fn severity(number: i64) -> Result<Severity> {
    Severity::ALL.get(number as usize).copied().ok_or_else(|| StorageError::Damaged(format!("severity {number}")))
}

fn finding_row(row: &AnyRow) -> Result<FindingRow> {
    let confidence = row.try_get::<i64, _>("confidence")?;
    Ok(FindingRow {
        fingerprint: row.try_get("fingerprint")?,
        rule_id: row.try_get("rule_id")?,
        title: row.try_get("title")?,
        message: row.try_get("message")?,
        severity: severity(row.try_get("severity")?)?,
        confidence: Confidence::ALL
            .get(confidence as usize)
            .copied()
            .ok_or_else(|| StorageError::Damaged(format!("confidence {confidence}")))?,
        assessment: row.try_get("assessment")?,
        domain: row.try_get("domain")?,
        category: row.try_get("category")?,
        path: row.try_get("path")?,
        line: row.try_get("line")?,
        open: flag(row, "is_open")?,
        new: flag(row, "is_new")?,
    })
}

fn analysis(row: &AnyRow) -> Result<Analysis> {
    let status: String = row.try_get("status")?;
    Ok(Analysis {
        id: row.try_get("id")?,
        status: from_json(&format!("\"{status}\""))?,
        created_at: row.try_get("created_at")?,
        revision: row.try_get("revision")?,
        error: row.try_get("error")?,
        overview: row.try_get::<Option<String>, _>("overview")?.map(|text| from_json(&text)).transpose()?,
        detailed: flag(row, "detailed")?,
    })
}

const ANALYSIS: &str = "SELECT id, status, created_at, revision, error, overview, \
     CASE WHEN report IS NULL THEN 0 ELSE 1 END AS detailed FROM analyses";
const FINDING_COLUMNS: &str = "analysis_id, position, fingerprint, rule_id, title, message, severity, confidence, \
     assessment, domain, category, language, path, line, is_open, is_new, data";

impl Database {
    /// Registers an analysis that is about to run.
    pub async fn begin_analysis(&self, project: i64, status: Status) -> Result<i64> {
        let row = sqlx::query("INSERT INTO analyses (project_id, status, created_at) VALUES ($1, $2, $3) RETURNING id")
            .bind(project)
            .bind(status.id())
            .bind(now())
            .fetch_one(&self.pool)
            .await?;
        Ok(row.try_get(0)?)
    }

    pub async fn analysis_running(&self, id: i64) -> Result<()> {
        sqlx::query("UPDATE analyses SET status = 'running' WHERE id = $1").bind(id).execute(&self.pool).await?;
        Ok(())
    }

    pub async fn fail_analysis(&self, id: i64, error: &str) -> Result<()> {
        sqlx::query("UPDATE analyses SET status = 'failed', error = $1 WHERE id = $2")
            .bind(error.to_string())
            .bind(id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// Analyses that a stopped server left behind can never finish.
    pub async fn fail_interrupted(&self) -> Result<()> {
        sqlx::query(
            "UPDATE analyses SET status = 'failed', error = 'The server was stopped before the analysis finished.' \
             WHERE status IN ('queued', 'running')",
        )
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Stores a report as a finished analysis and returns its id.
    pub async fn add_report(&self, project: i64, report: Report, revision: Option<String>) -> Result<i64> {
        let id = self.begin_analysis(project, Status::Running).await?;
        match self.finish_analysis(project, id, report, revision).await {
            Ok(()) => Ok(id),
            Err(e) => {
                self.fail_analysis(id, "The report could not be stored.").await?;
                Err(e)
            }
        }
    }

    /// Applies reviews, compares the report with the previous one and stores it.
    pub async fn finish_analysis(
        &self,
        project: i64,
        id: i64,
        mut report: Report,
        revision: Option<String>,
    ) -> Result<()> {
        report.apply_reviews(&self.review_reasons(project).await?);
        let previous = sqlx::query(
            "SELECT MAX(id) FROM analyses WHERE project_id = $1 AND id < $2 AND status = 'done' AND report IS NOT NULL",
        )
        .bind(project)
        .bind(id)
        .fetch_one(&self.pool)
        .await?;
        if let Some(previous) = previous.try_get::<Option<i64>, _>(0)?
            && let Some(previous) = self.report(previous).await?
        {
            report.compare_with_previous(&previous);
        }

        let overview = Overview::of(&report);
        let new: BTreeSet<&str> = report.comparison.iter().flat_map(|c| &c.new).map(String::as_str).collect();
        let findings =
            report.findings.iter().enumerate().map(|(i, f)| finding_values(id, i, f, new.contains(&*f.fingerprint)));
        let findings: Vec<Vec<Value>> = findings.collect();
        let mut sources: HashMap<String, String> = report.sources.drain(..).map(|s| (s.path, s.text)).collect();
        let (with_source, without): (Vec<_>, Vec<_>) =
            report.files.iter().map(|f| (f, sources.remove(&f.path))).partition(|(_, source)| source.is_some());
        let file = |f: &FileReport| vec![Value::from(id), f.path.as_str().into(), to_json(f).into()];
        let with_source = with_source.into_iter().map(|(f, source)| {
            let mut row = file(f);
            row.extend(source.map(Value::from));
            row
        });
        let with_source: Vec<Vec<Value>> = with_source.collect();
        let without = without.iter().map(|(f, _)| file(f)).collect();
        (report.findings, report.files) = (Vec::new(), Vec::new());

        let mut tx = self.pool.begin().await?;
        insert_all(&mut tx, "findings", FINDING_COLUMNS, findings).await?;
        insert_all(&mut tx, "files", "analysis_id, path, data, source", with_source).await?;
        insert_all(&mut tx, "files", "analysis_id, path, data", without).await?;
        sqlx::query("UPDATE analyses SET status = 'done', revision = $1, overview = $2, report = $3 WHERE id = $4")
            .bind(revision)
            .bind(to_json(&overview))
            .bind(to_json(&report))
            .bind(id)
            .execute(&mut *tx)
            .await?;
        prune(&mut tx, project, id).await?;
        tx.commit().await?;
        Ok(())
    }

    /// Analyses of a project, latest first.
    pub async fn analyses(&self, project: i64, limit: i64) -> Result<Vec<Analysis>> {
        let mut statement = Statement::new(format!("{ANALYSIS} WHERE project_id = "));
        statement.value(project).push(" ORDER BY id DESC LIMIT ").value(limit);
        statement.query().fetch_all(&self.pool).await?.iter().map(analysis).collect()
    }

    pub async fn analysis(&self, project: i64, id: i64) -> Result<Option<Analysis>> {
        let mut statement = Statement::new(format!("{ANALYSIS} WHERE project_id = "));
        statement.value(project).push(" AND id = ").value(id);
        statement.query().fetch_optional(&self.pool).await?.as_ref().map(analysis).transpose()
    }

    /// Latest finished analysis of a project.
    pub async fn latest(&self, project: i64) -> Result<Option<Analysis>> {
        let mut statement = Statement::new(format!("{ANALYSIS} WHERE status = 'done' AND project_id = "));
        statement.value(project).push(" ORDER BY id DESC LIMIT 1");
        statement.query().fetch_optional(&self.pool).await?.as_ref().map(analysis).transpose()
    }

    /// Report without findings and files, which can be large.
    pub async fn report_frame(&self, analysis: i64) -> Result<Option<Report>> {
        let row =
            sqlx::query("SELECT report FROM analyses WHERE id = $1").bind(analysis).fetch_optional(&self.pool).await?;
        let text = row.map(|row| row.try_get::<Option<String>, _>(0)).transpose()?.flatten();
        text.map(|text| from_json(&text)).transpose()
    }

    /// Complete report, without source texts.
    pub async fn report(&self, analysis: i64) -> Result<Option<Report>> {
        let Some(mut report) = self.report_frame(analysis).await? else { return Ok(None) };
        let rows = sqlx::query("SELECT data FROM findings WHERE analysis_id = $1 ORDER BY position")
            .bind(analysis)
            .fetch_all(&self.pool)
            .await?;
        report.findings = rows.iter().map(|r| from_json(&r.try_get::<String, _>(0)?)).collect::<Result<_>>()?;
        report.files = self.files(analysis).await?.into_iter().map(|f| f.report).collect();
        Ok(Some(report))
    }

    pub async fn findings(&self, analysis: i64, filter: &Filter, offset: i64, limit: i64) -> Result<Findings> {
        let count = |statement: Statement| {
            let sql = format!("SELECT COUNT(*) FROM findings WHERE {}", statement.sql);
            Statement { sql, ..statement }
        };
        let row = count(filter.condition(analysis, None)).query().fetch_one(&self.pool).await?;
        let mut page = filter.condition(analysis, None);
        page.sql = format!("SELECT * FROM findings WHERE {}", page.sql);
        page.push(match filter.sort {
            Sort::Severity => " ORDER BY severity DESC, confidence DESC, position",
            Sort::Location => " ORDER BY position",
            Sort::Rule => " ORDER BY rule_id, position",
        });
        page.push(" LIMIT ").value(limit).push(" OFFSET ").value(offset);
        let findings = page.query().fetch_all(&self.pool).await?.iter().map(finding_row).collect::<Result<_>>()?;

        let mut facets = Facets::default();
        for facet in [Facet::Severity, Facet::Domain, Facet::Category, Facet::Language, Facet::Rule] {
            let (column, target) = match facet {
                Facet::Severity => ("severity", &mut facets.severity),
                Facet::Domain => ("domain", &mut facets.domain),
                Facet::Category => ("category", &mut facets.category),
                Facet::Language => ("language", &mut facets.language),
                Facet::Rule => ("rule_id", &mut facets.rule),
            };
            let mut statement = filter.condition(analysis, Some(facet));
            statement.sql =
                format!("SELECT {column}, COUNT(*) FROM findings WHERE {} GROUP BY {column}", statement.sql);
            for row in statement.query().fetch_all(&self.pool).await? {
                let value = match facet {
                    Facet::Severity => severity(row.try_get(0)?)?.id().to_string(),
                    _ => row.try_get(0)?,
                };
                // Findings in manifests have no language.
                if !value.is_empty() {
                    target.insert(value, row.try_get(1)?);
                }
            }
        }
        Ok(Findings { total: row.try_get(0)?, findings, facets })
    }

    pub async fn finding(&self, analysis: i64, fingerprint: &str) -> Result<Option<Finding>> {
        let row = sqlx::query("SELECT data FROM findings WHERE analysis_id = $1 AND fingerprint = $2")
            .bind(analysis)
            .bind(fingerprint.to_string())
            .fetch_optional(&self.pool)
            .await?;
        row.map(|row| from_json(&row.try_get::<String, _>(0)?)).transpose()
    }

    /// All findings of one file in source order.
    pub async fn findings_in(&self, analysis: i64, path: &str) -> Result<Vec<Finding>> {
        let rows = sqlx::query("SELECT data FROM findings WHERE analysis_id = $1 AND path = $2 ORDER BY position")
            .bind(analysis)
            .bind(path.to_string())
            .fetch_all(&self.pool)
            .await?;
        rows.iter().map(|row| from_json(&row.try_get::<String, _>(0)?)).collect()
    }

    pub async fn files(&self, analysis: i64) -> Result<Vec<FileEntry>> {
        let rows = sqlx::query(
            "SELECT data, CASE WHEN source IS NULL THEN 0 ELSE 1 END AS has_source FROM files WHERE analysis_id = $1",
        )
        .bind(analysis)
        .fetch_all(&self.pool)
        .await?;
        let entry = |row: &AnyRow| {
            Ok(FileEntry {
                report: from_json(&row.try_get::<String, _>("data")?)?,
                has_source: flag(row, "has_source")?,
            })
        };
        let mut files: Vec<FileEntry> = rows.iter().map(entry).collect::<Result<_>>()?;
        // The order of text in PostgreSQL depends on its locale.
        files.sort_by(|a, b| a.report.path.cmp(&b.report.path));
        Ok(files)
    }

    pub async fn source(&self, analysis: i64, path: &str) -> Result<Option<SourceText>> {
        let row = sqlx::query("SELECT source FROM files WHERE analysis_id = $1 AND path = $2")
            .bind(analysis)
            .bind(path.to_string())
            .fetch_optional(&self.pool)
            .await?;
        let text = row.map(|row| row.try_get::<Option<String>, _>(0)).transpose()?.flatten();
        Ok(text.map(|text| SourceText { path: path.to_string(), text }))
    }

    /// Updates the latest analysis after the review of one finding has changed.
    pub(crate) async fn refresh_reviews(&self, project: i64, fingerprint: &str) -> Result<()> {
        let Some(latest) = self.latest(project).await? else { return Ok(()) };
        let Some(mut report) = self.report(latest.id).await? else { return Ok(()) };
        report.apply_reviews(&self.review_reasons(project).await?);
        let overview = Overview::of(&report);
        let finding = report.findings.iter().find(|f| f.fingerprint == fingerprint).cloned();
        let file = finding.as_ref().and_then(|f| report.files.iter().find(|r| r.path == f.location.path)).cloned();
        (report.findings, report.files) = (Vec::new(), Vec::new());

        let mut tx = self.pool.begin().await?;
        sqlx::query("UPDATE analyses SET overview = $1, report = $2 WHERE id = $3")
            .bind(to_json(&overview))
            .bind(to_json(&report))
            .bind(latest.id)
            .execute(&mut *tx)
            .await?;
        if let Some(finding) = finding {
            sqlx::query("UPDATE findings SET is_open = $1, data = $2 WHERE analysis_id = $3 AND fingerprint = $4")
                .bind(i64::from(finding.is_open()))
                .bind(to_json(&finding))
                .bind(latest.id)
                .bind(fingerprint.to_string())
                .execute(&mut *tx)
                .await?;
        }
        if let Some(file) = file {
            sqlx::query("UPDATE files SET data = $1 WHERE analysis_id = $2 AND path = $3")
                .bind(to_json(&file))
                .bind(latest.id)
                .bind(file.path)
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await?;
        Ok(())
    }
}

fn finding_values(analysis: i64, position: usize, f: &Finding, new: bool) -> Vec<Value> {
    vec![
        analysis.into(),
        (position as i64).into(),
        f.fingerprint.as_str().into(),
        f.rule_id.as_str().into(),
        f.title.as_str().into(),
        f.message.as_str().into(),
        (f.severity as i64).into(),
        (f.confidence as i64).into(),
        f.assessment.id().into(),
        f.domain.id().into(),
        f.category.id().into(),
        f.language.map_or("", |l| l.id()).into(),
        f.location.path.as_str().into(),
        f.location.start_line.into(),
        f.is_open().into(),
        new.into(),
        to_json(f).into(),
    ]
}

/// Drops what is no longer needed after `latest` has been stored.
async fn prune(connection: &mut AnyConnection, project: i64, latest: i64) -> Result<()> {
    let oldest = |keep: i64| {
        let mut s = Statement::new("SELECT id FROM analyses WHERE status = 'done' AND project_id = ");
        s.value(project).push(" ORDER BY id DESC LIMIT 1 OFFSET ").value(keep - 1);
        s.query()
    };
    if let Some(row) = oldest(KEEP_DETAILS).fetch_optional(&mut *connection).await? {
        let first: i64 = row.try_get(0)?;
        let older = "(SELECT id FROM analyses WHERE project_id = $1 AND id < $2)";
        for sql in [
            format!("DELETE FROM findings WHERE analysis_id IN {older}"),
            format!("DELETE FROM files WHERE analysis_id IN {older}"),
            "UPDATE analyses SET report = NULL WHERE project_id = $1 AND id < $2 AND report IS NOT NULL".to_string(),
        ] {
            sqlx::query(sqlx::AssertSqlSafe(sql)).bind(project).bind(first).execute(&mut *connection).await?;
        }
    }
    if let Some(row) = oldest(KEEP_HISTORY).fetch_optional(&mut *connection).await? {
        sqlx::query("DELETE FROM analyses WHERE project_id = $1 AND id < $2")
            .bind(project)
            .bind(row.try_get::<i64, _>(0)?)
            .execute(&mut *connection)
            .await?;
    }
    sqlx::query(
        "UPDATE files SET source = NULL WHERE source IS NOT NULL AND analysis_id IN \
         (SELECT id FROM analyses WHERE project_id = $1 AND id < $2)",
    )
    .bind(project)
    .bind(latest)
    .execute(&mut *connection)
    .await?;
    Ok(())
}
