//! Projects, decisions of reviewers and rule packs.

use crate::{Database, Result, from_json, now, to_json, unique};
use serde::{Deserialize, Serialize};
use sqlx::Row;
use sqlx::any::AnyRow;
use std::collections::BTreeMap;

/// Where the code of a project comes from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase", deny_unknown_fields)]
pub enum Source {
    /// Reports are produced elsewhere, usually by a build.
    Upload,
    /// Folder that somebody uploads with the browser for each analysis.
    Folder,
    /// Directory on this computer. Only the command line creates such projects.
    Directory { path: String },
    /// Public repository that the server clones.
    Git {
        url: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        branch: Option<String>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Project {
    #[serde(skip)]
    pub id: i64,
    pub slug: String,
    pub name: String,
    pub source: Source,
    /// Member that the project belongs to. Projects of the whole server have none.
    #[serde(skip)]
    pub owner: Option<i64>,
    /// Visible without signing in.
    pub public: bool,
    /// Text of a `codeforge.toml` that replaces the one of the repository. Empty when unused.
    pub config: String,
    pub created_at: String,
}

/// Editable part of a project.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProjectChange {
    pub name: String,
    pub source: Source,
    #[serde(default)]
    pub public: bool,
    #[serde(default)]
    pub config: String,
}

/// An accepted finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Review {
    pub fingerprint: String,
    pub reason: String,
    pub author: String,
    pub created_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Pack {
    pub name: String,
    pub content: String,
    pub updated_at: String,
}

fn project(row: &AnyRow) -> Result<Project> {
    Ok(Project {
        id: row.try_get("id")?,
        slug: row.try_get("slug")?,
        name: row.try_get("name")?,
        source: from_json(&row.try_get::<String, _>("source")?)?,
        owner: row.try_get("owner_id")?,
        public: crate::flag(row, "is_public")?,
        config: row.try_get("config")?,
        created_at: row.try_get("created_at")?,
    })
}

impl Database {
    pub async fn add_project(&self, slug: &str, change: &ProjectChange, owner: Option<i64>) -> Result<Project> {
        let row = sqlx::query(
            "INSERT INTO projects (slug, name, source, is_public, config, created_at, owner_id) \
             VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING *",
        )
        .bind(slug.to_string())
        .bind(change.name.clone())
        .bind(to_json(&change.source))
        .bind(i64::from(change.public))
        .bind(change.config.clone())
        .bind(now())
        .bind(owner)
        .fetch_one(&self.pool)
        .await
        .map_err(unique(|| format!("project `{slug}`")))?;
        project(&row)
    }

    pub async fn projects(&self) -> Result<Vec<Project>> {
        let rows = sqlx::query("SELECT * FROM projects ORDER BY LOWER(name), id").fetch_all(&self.pool).await?;
        rows.iter().map(project).collect()
    }

    /// Projects of a member.
    pub async fn projects_of(&self, owner: i64) -> Result<Vec<Project>> {
        let rows = sqlx::query("SELECT * FROM projects WHERE owner_id = $1 ORDER BY LOWER(name), id")
            .bind(owner)
            .fetch_all(&self.pool)
            .await?;
        rows.iter().map(project).collect()
    }

    pub async fn project(&self, slug: &str) -> Result<Option<Project>> {
        let row = sqlx::query("SELECT * FROM projects WHERE slug = $1")
            .bind(slug.to_string())
            .fetch_optional(&self.pool)
            .await?;
        row.as_ref().map(project).transpose()
    }

    pub async fn update_project(&self, id: i64, change: &ProjectChange) -> Result<()> {
        sqlx::query("UPDATE projects SET name = $1, source = $2, is_public = $3, config = $4 WHERE id = $5")
            .bind(change.name.clone())
            .bind(to_json(&change.source))
            .bind(i64::from(change.public))
            .bind(change.config.clone())
            .bind(id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// Deletes the project with its history, reviews and tokens.
    pub async fn delete_project(&self, id: i64) -> Result<()> {
        sqlx::query("DELETE FROM projects WHERE id = $1").bind(id).execute(&self.pool).await?;
        Ok(())
    }

    pub async fn reviews(&self, project: i64) -> Result<Vec<Review>> {
        let rows = sqlx::query(
            "SELECT fingerprint, reason, author, created_at FROM reviews WHERE project_id = $1 ORDER BY created_at, fingerprint",
        )
        .bind(project)
        .fetch_all(&self.pool)
        .await?;
        let review = |row: &AnyRow| {
            Ok(Review {
                fingerprint: row.try_get("fingerprint")?,
                reason: row.try_get("reason")?,
                author: row.try_get("author")?,
                created_at: row.try_get("created_at")?,
            })
        };
        rows.iter().map(review).collect()
    }

    pub(crate) async fn review_reasons(&self, project: i64) -> Result<BTreeMap<String, String>> {
        Ok(self.reviews(project).await?.into_iter().map(|r| (r.fingerprint, r.reason)).collect())
    }

    /// Accepts a finding and updates the latest analysis.
    pub async fn accept(&self, project: i64, fingerprint: &str, reason: &str, author: &str) -> Result<()> {
        sqlx::query(
            "INSERT INTO reviews (project_id, fingerprint, reason, author, created_at) VALUES ($1, $2, $3, $4, $5) \
             ON CONFLICT (project_id, fingerprint) \
             DO UPDATE SET reason = excluded.reason, author = excluded.author, created_at = excluded.created_at",
        )
        .bind(project)
        .bind(fingerprint.to_string())
        .bind(reason.to_string())
        .bind(author.to_string())
        .bind(now())
        .execute(&self.pool)
        .await?;
        self.refresh_reviews(project, fingerprint).await
    }

    /// Takes an acceptance back. Returns `false` when there was none.
    pub async fn reopen(&self, project: i64, fingerprint: &str) -> Result<bool> {
        let result = sqlx::query("DELETE FROM reviews WHERE project_id = $1 AND fingerprint = $2")
            .bind(project)
            .bind(fingerprint.to_string())
            .execute(&self.pool)
            .await?;
        if result.rows_affected() == 0 {
            return Ok(false);
        }
        self.refresh_reviews(project, fingerprint).await?;
        Ok(true)
    }

    pub async fn packs(&self) -> Result<Vec<Pack>> {
        let rows =
            sqlx::query("SELECT name, content, updated_at FROM packs ORDER BY name").fetch_all(&self.pool).await?;
        let pack = |row: &AnyRow| {
            Ok(Pack {
                name: row.try_get("name")?,
                content: row.try_get("content")?,
                updated_at: row.try_get("updated_at")?,
            })
        };
        rows.iter().map(pack).collect()
    }

    pub async fn save_pack(&self, name: &str, content: &str) -> Result<()> {
        sqlx::query(
            "INSERT INTO packs (name, content, updated_at) VALUES ($1, $2, $3) \
             ON CONFLICT (name) DO UPDATE SET content = excluded.content, updated_at = excluded.updated_at",
        )
        .bind(name.to_string())
        .bind(content.to_string())
        .bind(now())
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn delete_pack(&self, name: &str) -> Result<bool> {
        let result =
            sqlx::query("DELETE FROM packs WHERE name = $1").bind(name.to_string()).execute(&self.pool).await?;
        Ok(result.rows_affected() > 0)
    }
}
