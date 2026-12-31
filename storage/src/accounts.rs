//! Users, their sessions and the access tokens of projects. Only hashes of secrets get here.

use crate::{Database, Result, StorageError, now, unique, unix_now};
use serde::{Deserialize, Serialize};
use sqlx::any::AnyRow;
use sqlx::{AssertSqlSafe, Row};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    /// May change everything.
    Admin,
    /// Sees all projects.
    Viewer,
    /// Has projects of its own and sees public ones. Everybody who registers starts like this.
    Member,
}

impl Role {
    pub fn id(self) -> &'static str {
        match self {
            Role::Admin => "admin",
            Role::Viewer => "viewer",
            Role::Member => "member",
        }
    }
}

impl std::str::FromStr for Role {
    type Err = String;

    fn from_str(text: &str) -> std::result::Result<Role, String> {
        match text {
            "admin" => Ok(Role::Admin),
            "viewer" => Ok(Role::Viewer),
            "member" => Ok(Role::Member),
            _ => Err(format!("unknown role `{text}` (expected one of: admin, viewer, member)")),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct User {
    #[serde(skip)]
    pub id: i64,
    pub name: String,
    pub role: Role,
    pub created_at: String,
}

/// Everything that is stored about a user, except for the hash of the password.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Account {
    pub uid: i64,
    pub name: String,
    pub role: Role,
    pub email: Option<String>,
    pub created_at: String,
    /// Address of the registration. Addresses are erased after a while.
    pub created_ip: Option<String>,
    pub last_ip: Option<String>,
    pub last_sign_in_at: Option<String>,
    pub terms_accepted_at: Option<String>,
    pub blocked_at: Option<String>,
    pub block_reason: Option<String>,
    /// Number of places where the user is signed in.
    pub sessions: i64,
    pub projects: i64,
}

/// What somebody enters to get an account.
#[derive(Debug, Clone)]
pub struct Registration {
    pub name: String,
    pub email: Option<String>,
    pub password_hash: String,
    pub address: String,
}

/// An address that may not use the server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BlockedAddress {
    pub address: String,
    pub reason: String,
    pub created_at: String,
}

/// Lets a build upload reports to one project.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Token {
    pub id: i64,
    pub name: String,
    pub created_at: String,
    pub last_used_at: Option<String>,
}

fn user(row: &AnyRow) -> Result<User> {
    Ok(User {
        id: row.try_get("id")?,
        name: row.try_get("name")?,
        role: row.try_get::<String, _>("role")?.parse().map_err(StorageError::Damaged)?,
        created_at: row.try_get("created_at")?,
    })
}

const ACCOUNT: &str = "SELECT u.id, u.name, u.role, u.email, u.created_at, u.created_ip, u.last_ip, u.last_sign_in_at, \
     u.terms_accepted_at, u.blocked_at, u.block_reason, \
     (SELECT COUNT(*) FROM sessions s WHERE s.user_id = u.id AND s.expires_at > $1) AS sessions, \
     (SELECT COUNT(*) FROM projects p WHERE p.owner_id = u.id) AS projects FROM users u";

fn account(row: &AnyRow) -> Result<Account> {
    Ok(Account {
        uid: row.try_get("id")?,
        name: row.try_get("name")?,
        role: row.try_get::<String, _>("role")?.parse().map_err(StorageError::Damaged)?,
        email: row.try_get("email")?,
        created_at: row.try_get("created_at")?,
        created_ip: row.try_get("created_ip")?,
        last_ip: row.try_get("last_ip")?,
        last_sign_in_at: row.try_get("last_sign_in_at")?,
        terms_accepted_at: row.try_get("terms_accepted_at")?,
        blocked_at: row.try_get("blocked_at")?,
        block_reason: row.try_get("block_reason")?,
        sessions: row.try_get("sessions")?,
        projects: row.try_get("projects")?,
    })
}

impl Database {
    /// Creates a member who has accepted the terms, and returns the id.
    pub async fn register(&self, new: &Registration) -> Result<i64> {
        let time = now();
        let row = sqlx::query(
            "INSERT INTO users (name, password_hash, role, created_at, email, created_ip, terms_accepted_at) \
             VALUES ($1, $2, 'member', $3, $4, $5, $3) RETURNING id",
        )
        .bind(new.name.clone())
        .bind(new.password_hash.clone())
        .bind(time)
        .bind(new.email.clone())
        .bind(new.address.clone())
        .fetch_one(&self.pool)
        .await
        .map_err(unique(|| format!("user `{}`", new.name)))?;
        Ok(row.try_get(0)?)
    }

    pub async fn account(&self, id: i64) -> Result<Option<Account>> {
        let row = sqlx::query(AssertSqlSafe(format!("{ACCOUNT} WHERE u.id = $2")))
            .bind(unix_now())
            .bind(id)
            .fetch_optional(&self.pool)
            .await?;
        row.as_ref().map(account).transpose()
    }

    /// Users whose name, email or address contains the text, or whose id it is. Also returns how many there are.
    pub async fn accounts(&self, search: &str, offset: i64, limit: i64) -> Result<(i64, Vec<Account>)> {
        let search = search.trim().to_lowercase();
        let pattern = format!("%{}%", search.replace('\\', "\\\\").replace('%', "\\%").replace('_', "\\_"));
        let condition = |first: usize| {
            format!(
                "(LOWER(u.name) LIKE ${first} ESCAPE '\\' OR LOWER(COALESCE(u.email, '')) LIKE ${first} ESCAPE '\\' \
                 OR u.id = ${} OR u.last_ip = ${} OR u.created_ip = ${2})",
                first + 1,
                first + 2,
                first + 2
            )
        };
        let id = search.parse::<i64>().unwrap_or(-1);
        let total = sqlx::query(AssertSqlSafe(format!("SELECT COUNT(*) FROM users u WHERE {}", condition(1))))
            .bind(pattern.clone())
            .bind(id)
            .bind(search.clone())
            .fetch_one(&self.pool)
            .await?;
        let sql = format!("{ACCOUNT} WHERE {} ORDER BY LOWER(u.name) LIMIT $5 OFFSET $6", condition(2));
        let rows = sqlx::query(AssertSqlSafe(sql))
            .bind(unix_now())
            .bind(pattern)
            .bind(id)
            .bind(search)
            .bind(limit)
            .bind(offset)
            .fetch_all(&self.pool)
            .await?;
        Ok((total.try_get(0)?, rows.iter().map(account).collect::<Result<_>>()?))
    }

    /// Changes name and email. Decisions of the user keep pointing to the new name.
    pub async fn update_account(&self, id: i64, name: &str, email: Option<&str>) -> Result<()> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("UPDATE reviews SET author = $1 WHERE author = (SELECT name FROM users WHERE id = $2)")
            .bind(name.to_string())
            .bind(id)
            .execute(&mut *tx)
            .await?;
        sqlx::query("UPDATE users SET name = $1, email = $2 WHERE id = $3")
            .bind(name.to_string())
            .bind(email.map(str::to_string))
            .bind(id)
            .execute(&mut *tx)
            .await
            .map_err(unique(|| format!("user `{name}`")))?;
        tx.commit().await?;
        Ok(())
    }

    /// Blocks a user and ends all sessions.
    pub async fn block_user(&self, id: i64, reason: &str) -> Result<()> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("UPDATE users SET blocked_at = $1, block_reason = $2 WHERE id = $3")
            .bind(now())
            .bind(reason.to_string())
            .bind(id)
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM sessions WHERE user_id = $1").bind(id).execute(&mut *tx).await?;
        tx.commit().await?;
        Ok(())
    }

    pub async fn unblock_user(&self, id: i64) -> Result<()> {
        sqlx::query("UPDATE users SET blocked_at = NULL, block_reason = NULL WHERE id = $1")
            .bind(id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// Signs a user out everywhere.
    pub async fn end_sessions(&self, user: i64) -> Result<()> {
        sqlx::query("DELETE FROM sessions WHERE user_id = $1").bind(user).execute(&self.pool).await?;
        Ok(())
    }

    pub async fn block_address(&self, address: &str, reason: &str) -> Result<()> {
        sqlx::query(
            "INSERT INTO blocked_addresses (address, reason, created_at) VALUES ($1, $2, $3) \
             ON CONFLICT (address) DO UPDATE SET reason = excluded.reason, created_at = excluded.created_at",
        )
        .bind(address.to_string())
        .bind(reason.to_string())
        .bind(now())
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn unblock_address(&self, address: &str) -> Result<bool> {
        let result = sqlx::query("DELETE FROM blocked_addresses WHERE address = $1")
            .bind(address.to_string())
            .execute(&self.pool)
            .await?;
        Ok(result.rows_affected() > 0)
    }

    pub async fn blocked_addresses(&self) -> Result<Vec<BlockedAddress>> {
        let rows =
            sqlx::query("SELECT address, reason, created_at FROM blocked_addresses ORDER BY created_at DESC, address")
                .fetch_all(&self.pool)
                .await?;
        let entry = |row: &AnyRow| {
            Ok(BlockedAddress {
                address: row.try_get("address")?,
                reason: row.try_get("reason")?,
                created_at: row.try_get("created_at")?,
            })
        };
        rows.iter().map(entry).collect()
    }

    /// Erases personal data that is no longer needed: addresses of users after `address_days`, blocked
    /// addresses after `block_days`, and sessions that have ended.
    pub async fn expire_personal_data(&self, address_days: i64, block_days: i64) -> Result<()> {
        let before = |days: i64| codeforge_core::time::rfc3339(unix_now() - days * 24 * 3600);
        for sql in [
            "UPDATE users SET created_ip = NULL WHERE created_ip IS NOT NULL AND created_at < $1",
            "UPDATE users SET last_ip = NULL WHERE last_ip IS NOT NULL AND last_sign_in_at < $1",
        ] {
            sqlx::query(sql).bind(before(address_days)).execute(&self.pool).await?;
        }
        sqlx::query("DELETE FROM blocked_addresses WHERE created_at < $1")
            .bind(before(block_days))
            .execute(&self.pool)
            .await?;
        sqlx::query("DELETE FROM sessions WHERE expires_at <= $1").bind(unix_now()).execute(&self.pool).await?;
        Ok(())
    }

    pub async fn add_user(&self, name: &str, password_hash: &str, role: Role) -> Result<()> {
        sqlx::query("INSERT INTO users (name, password_hash, role, created_at) VALUES ($1, $2, $3, $4)")
            .bind(name.to_string())
            .bind(password_hash.to_string())
            .bind(role.id())
            .bind(now())
            .execute(&self.pool)
            .await
            .map_err(unique(|| format!("user `{name}`")))?;
        Ok(())
    }

    pub async fn users(&self) -> Result<Vec<User>> {
        sqlx::query("SELECT id, name, role, created_at FROM users ORDER BY name")
            .fetch_all(&self.pool)
            .await?
            .iter()
            .map(user)
            .collect()
    }

    /// The user together with the hash of the password. Upper and lower case make no difference.
    pub async fn user(&self, name: &str) -> Result<Option<(User, String)>> {
        let row =
            sqlx::query("SELECT id, name, role, created_at, password_hash FROM users WHERE LOWER(name) = LOWER($1)")
                .bind(name.to_string())
                .fetch_optional(&self.pool)
                .await?;
        row.map(|row| Ok((user(&row)?, row.try_get("password_hash")?))).transpose()
    }

    /// Changes the password and ends all sessions of the user.
    pub async fn set_password(&self, user: i64, password_hash: &str) -> Result<()> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("UPDATE users SET password_hash = $1 WHERE id = $2")
            .bind(password_hash.to_string())
            .bind(user)
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM sessions WHERE user_id = $1").bind(user).execute(&mut *tx).await?;
        tx.commit().await?;
        Ok(())
    }

    /// Returns `false` when this would leave the instance without an administrator.
    pub async fn set_role(&self, user: i64, role: Role) -> Result<bool> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("UPDATE users SET role = $1 WHERE id = $2").bind(role.id()).bind(user).execute(&mut *tx).await?;
        self.commit_with_admin(tx).await
    }

    /// Deletes everything about a user, including the projects. Decisions in projects of others stay without
    /// the name. Returns `false` when this would leave the instance without an administrator.
    pub async fn delete_user(&self, user: i64) -> Result<bool> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("UPDATE reviews SET author = 'deleted user' WHERE author = (SELECT name FROM users WHERE id = $1)")
            .bind(user)
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM users WHERE id = $1").bind(user).execute(&mut *tx).await?;
        self.commit_with_admin(tx).await
    }

    async fn commit_with_admin(&self, mut tx: sqlx::Transaction<'_, sqlx::Any>) -> Result<bool> {
        let row = sqlx::query("SELECT COUNT(*) FROM users WHERE role = 'admin'").fetch_one(&mut *tx).await?;
        if row.try_get::<i64, _>(0)? == 0 {
            tx.rollback().await?;
            return Ok(false);
        }
        tx.commit().await?;
        Ok(true)
    }

    /// Starts a session and remembers from where.
    pub async fn start_session(&self, user: i64, token_hash: &str, seconds: i64, address: &str) -> Result<()> {
        sqlx::query("UPDATE users SET last_ip = $1, last_sign_in_at = $2 WHERE id = $3")
            .bind(address.to_string())
            .bind(now())
            .bind(user)
            .execute(&self.pool)
            .await?;
        sqlx::query("DELETE FROM sessions WHERE expires_at <= $1").bind(unix_now()).execute(&self.pool).await?;
        sqlx::query("INSERT INTO sessions (token_hash, user_id, expires_at) VALUES ($1, $2, $3)")
            .bind(token_hash.to_string())
            .bind(user)
            .bind(unix_now() + seconds)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    pub async fn session_user(&self, token_hash: &str) -> Result<Option<User>> {
        let row = sqlx::query(
            "SELECT u.id, u.name, u.role, u.created_at FROM sessions s JOIN users u ON u.id = s.user_id \
             WHERE s.token_hash = $1 AND s.expires_at > $2 AND u.blocked_at IS NULL",
        )
        .bind(token_hash.to_string())
        .bind(unix_now())
        .fetch_optional(&self.pool)
        .await?;
        row.as_ref().map(user).transpose()
    }

    pub async fn end_session(&self, token_hash: &str) -> Result<()> {
        sqlx::query("DELETE FROM sessions WHERE token_hash = $1")
            .bind(token_hash.to_string())
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    pub async fn add_token(&self, project: i64, name: &str, token_hash: &str) -> Result<Token> {
        let created_at = now();
        let row = sqlx::query(
            "INSERT INTO tokens (name, token_hash, project_id, created_at) VALUES ($1, $2, $3, $4) RETURNING id",
        )
        .bind(name.to_string())
        .bind(token_hash.to_string())
        .bind(project)
        .bind(created_at.clone())
        .fetch_one(&self.pool)
        .await?;
        Ok(Token { id: row.try_get(0)?, name: name.to_string(), created_at, last_used_at: None })
    }

    pub async fn tokens(&self, project: i64) -> Result<Vec<Token>> {
        let rows =
            sqlx::query("SELECT id, name, created_at, last_used_at FROM tokens WHERE project_id = $1 ORDER BY id")
                .bind(project)
                .fetch_all(&self.pool)
                .await?;
        let token = |row: &AnyRow| {
            Ok(Token {
                id: row.try_get("id")?,
                name: row.try_get("name")?,
                created_at: row.try_get("created_at")?,
                last_used_at: row.try_get("last_used_at")?,
            })
        };
        rows.iter().map(token).collect()
    }

    pub async fn delete_token(&self, project: i64, id: i64) -> Result<bool> {
        let result = sqlx::query("DELETE FROM tokens WHERE id = $1 AND project_id = $2")
            .bind(id)
            .bind(project)
            .execute(&self.pool)
            .await?;
        Ok(result.rows_affected() > 0)
    }

    /// Project that a token gives access to. Tokens of blocked users do not work.
    pub async fn token_project(&self, token_hash: &str) -> Result<Option<i64>> {
        let row = sqlx::query(
            "UPDATE tokens SET last_used_at = $1 WHERE token_hash = $2 AND project_id NOT IN \
             (SELECT p.id FROM projects p JOIN users u ON u.id = p.owner_id WHERE u.blocked_at IS NOT NULL) \
             RETURNING project_id",
        )
        .bind(now())
        .bind(token_hash.to_string())
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.map(|row| row.try_get(0)).transpose()?)
    }
}
