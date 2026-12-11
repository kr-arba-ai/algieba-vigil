//! Accounts, sessions and the auth audit trail in PostgreSQL. Hashing and
//! policy (idle timeout, lockout) live in vigil-server; this is storage only.

use serde::{Deserialize, Serialize};
use sqlx::Row;
use sqlx::postgres::PgRow;
use vigil_common::Timestamp;

use crate::{Result, Store, StoreError, ts_text};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    /// Read only.
    Viewer,
    /// Works events, runs AI analysis.
    Analyst,
    /// Everything, plus account management.
    Admin,
}

impl Role {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Viewer => "viewer",
            Self::Analyst => "analyst",
            Self::Admin => "admin",
        }
    }

    fn parse(s: &str) -> Result<Self> {
        match s {
            "viewer" => Ok(Self::Viewer),
            "analyst" => Ok(Self::Analyst),
            "admin" => Ok(Self::Admin),
            other => Err(StoreError::Data(format!("unknown role `{other}`"))),
        }
    }
}

/// An account without its password hash: safe to return from the API.
#[derive(Debug, Clone, Serialize)]
pub struct User {
    pub id: i64,
    pub login: String,
    pub display_name: String,
    pub role: Role,
    pub active: bool,
    pub created_at: Timestamp,
    pub password_changed_at: Timestamp,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_login_at: Option<Timestamp>,
}

pub struct NewUser<'a> {
    pub login: &'a str,
    pub display_name: &'a str,
    pub password_hash: &'a str,
    pub role: Role,
}

/// Fields an admin can change. `None` keeps the current value.
#[derive(Default)]
pub struct UserUpdate<'a> {
    pub display_name: Option<&'a str>,
    pub role: Option<Role>,
    pub active: Option<bool>,
    pub password_hash: Option<&'a str>,
}

pub struct NewSession<'a> {
    pub token_hash: &'a [u8],
    pub user_id: i64,
    pub expires_at: Timestamp,
    pub ip: &'a str,
    pub user_agent: &'a str,
}

pub struct AuditEntry<'a> {
    pub login: &'a str,
    pub user_id: Option<i64>,
    pub actor: &'a str,
    /// `login_ok`, `login_failed`, `login_locked`, `logout`, `password_changed`,
    /// `user_created`, `user_updated`, `password_reset`, `bootstrap`.
    pub kind: &'a str,
    pub ip: &'a str,
    pub detail: &'a str,
}

#[derive(Debug, Clone, Serialize)]
pub struct AuditRow {
    pub at: Timestamp,
    pub login: String,
    pub actor: String,
    pub kind: String,
    pub ip: String,
    pub detail: String,
}

/// Columns `user_row` reads. A macro so queries stay `&'static str`
/// (sqlx refuses runtime-built SQL); `$p` is an optional table prefix.
macro_rules! user_cols {
    () => { user_cols!("") };
    ($p:literal) => {
        concat!(
            $p, "id, ", $p, "login, ", $p, "display_name, ", $p, "role, ", $p, "active, ",
            "to_json(", $p, "created_at)#>>'{}' AS created_at, ",
            "to_json(", $p, "password_changed_at)#>>'{}' AS password_changed_at, ",
            "to_json(", $p, "last_login_at)#>>'{}' AS last_login_at"
        )
    };
}

fn parse_ts(r: &PgRow, col: &str) -> Result<Timestamp> {
    let s: String = r.try_get(col)?;
    s.parse().map_err(|e| StoreError::Data(format!("{col} `{s}`: {e}")))
}

fn user_row(r: &PgRow) -> Result<User> {
    let last: Option<String> = r.try_get("last_login_at")?;
    Ok(User {
        id: r.try_get("id")?,
        login: r.try_get("login")?,
        display_name: r.try_get("display_name")?,
        role: Role::parse(&r.try_get::<String, _>("role")?)?,
        active: r.try_get("active")?,
        created_at: parse_ts(r, "created_at")?,
        password_changed_at: parse_ts(r, "password_changed_at")?,
        last_login_at: last.map(|s| s.parse().map_err(|e| StoreError::Data(format!("last_login_at: {e}")))).transpose()?,
    })
}

impl Store {
    pub async fn user_count(&self) -> Result<u64> {
        let n: i64 = sqlx::query_scalar("SELECT count(*) FROM users").fetch_one(&self.pg).await?;
        Ok(n as u64)
    }

    /// Returns `None` when the login is taken.
    pub async fn create_user(&self, u: &NewUser<'_>) -> Result<Option<User>> {
        let now = ts_text(Timestamp::now());
        let row = sqlx::query(concat!(
            "INSERT INTO users (login, display_name, password_hash, role, created_at, updated_at, password_changed_at)
             VALUES ($1, $2, $3, $4, $5::timestamptz, $5::timestamptz, $5::timestamptz)
             ON CONFLICT (login) DO NOTHING
             RETURNING ",
            user_cols!()
        ))
        .bind(u.login)
        .bind(u.display_name)
        .bind(u.password_hash)
        .bind(u.role.as_str())
        .bind(now)
        .fetch_optional(&self.pg)
        .await?;
        row.as_ref().map(user_row).transpose()
    }

    pub async fn users(&self) -> Result<Vec<User>> {
        let rows = sqlx::query(concat!("SELECT ", user_cols!(), " FROM users ORDER BY login")).fetch_all(&self.pg).await?;
        rows.iter().map(user_row).collect()
    }

    pub async fn user(&self, id: i64) -> Result<Option<User>> {
        let row = sqlx::query(concat!("SELECT ", user_cols!(), " FROM users WHERE id = $1"))
            .bind(id)
            .fetch_optional(&self.pg)
            .await?;
        row.as_ref().map(user_row).transpose()
    }

    /// The account and its password hash, for checking a login.
    pub async fn user_for_login(&self, login: &str) -> Result<Option<(User, String)>> {
        let row = sqlx::query(concat!("SELECT ", user_cols!(), ", password_hash FROM users WHERE login = $1"))
            .bind(login)
            .fetch_optional(&self.pg)
            .await?;
        row.map(|r| Ok((user_row(&r)?, r.try_get("password_hash")?))).transpose()
    }

    pub async fn password_hash(&self, user_id: i64) -> Result<Option<String>> {
        Ok(sqlx::query_scalar("SELECT password_hash FROM users WHERE id = $1")
            .bind(user_id)
            .fetch_optional(&self.pg)
            .await?)
    }

    pub async fn update_user(&self, id: i64, u: &UserUpdate<'_>) -> Result<Option<User>> {
        let now = ts_text(Timestamp::now());
        let row = sqlx::query(concat!(
            "UPDATE users SET
               display_name = COALESCE($2, display_name),
               role = COALESCE($3, role),
               active = COALESCE($4, active),
               password_hash = COALESCE($5, password_hash),
               password_changed_at = CASE WHEN $5 IS NULL THEN password_changed_at ELSE $6::timestamptz END,
               updated_at = $6::timestamptz
             WHERE id = $1
             RETURNING ",
            user_cols!()
        ))
        .bind(id)
        .bind(u.display_name)
        .bind(u.role.map(Role::as_str))
        .bind(u.active)
        .bind(u.password_hash)
        .bind(now)
        .fetch_optional(&self.pg)
        .await?;
        row.as_ref().map(user_row).transpose()
    }

    pub async fn mark_login(&self, id: i64) -> Result<()> {
        sqlx::query("UPDATE users SET last_login_at = $2::timestamptz WHERE id = $1")
            .bind(id)
            .bind(ts_text(Timestamp::now()))
            .execute(&self.pg)
            .await?;
        Ok(())
    }

    pub async fn create_session(&self, s: &NewSession<'_>) -> Result<()> {
        let now = ts_text(Timestamp::now());
        sqlx::query(
            "INSERT INTO sessions (token_hash, user_id, created_at, last_seen, expires_at, ip, user_agent)
             VALUES ($1, $2, $3::timestamptz, $3::timestamptz, $4::timestamptz, $5, $6)",
        )
        .bind(s.token_hash)
        .bind(s.user_id)
        .bind(now)
        .bind(ts_text(s.expires_at))
        .bind(s.ip)
        .bind(s.user_agent)
        .execute(&self.pg)
        .await?;
        Ok(())
    }

    /// The session's account and when the session was last used, if the
    /// session exists, has not hit its absolute expiry, and the account is active.
    pub async fn session_user(&self, token_hash: &[u8]) -> Result<Option<(User, Timestamp)>> {
        let row = sqlx::query(concat!(
            "SELECT ",
            user_cols!("u."),
            ", to_json(s.last_seen)#>>'{}' AS session_last_seen
             FROM sessions s JOIN users u ON u.id = s.user_id
             WHERE s.token_hash = $1 AND s.expires_at > now() AND u.active"
        ))
        .bind(token_hash)
        .fetch_optional(&self.pg)
        .await?;
        row.map(|r| Ok((user_row(&r)?, parse_ts(&r, "session_last_seen")?))).transpose()
    }

    pub async fn touch_session(&self, token_hash: &[u8]) -> Result<()> {
        sqlx::query("UPDATE sessions SET last_seen = $2::timestamptz WHERE token_hash = $1")
            .bind(token_hash)
            .bind(ts_text(Timestamp::now()))
            .execute(&self.pg)
            .await?;
        Ok(())
    }

    pub async fn delete_session(&self, token_hash: &[u8]) -> Result<()> {
        sqlx::query("DELETE FROM sessions WHERE token_hash = $1").bind(token_hash).execute(&self.pg).await?;
        Ok(())
    }

    /// Logs the account out everywhere, optionally keeping one session.
    pub async fn delete_user_sessions(&self, user_id: i64, keep: Option<&[u8]>) -> Result<()> {
        sqlx::query("DELETE FROM sessions WHERE user_id = $1 AND ($2::bytea IS NULL OR token_hash <> $2)")
            .bind(user_id)
            .bind(keep)
            .execute(&self.pg)
            .await?;
        Ok(())
    }

    /// Removes sessions idle longer than `idle_secs` or past their expiry.
    pub async fn prune_sessions(&self, idle_secs: u64) -> Result<u64> {
        let r = sqlx::query("DELETE FROM sessions WHERE expires_at <= now() OR last_seen < now() - make_interval(secs => $1)")
            .bind(idle_secs as f64)
            .execute(&self.pg)
            .await?;
        Ok(r.rows_affected())
    }

    pub async fn audit(&self, a: &AuditEntry<'_>) -> Result<()> {
        sqlx::query(
            "INSERT INTO auth_audit (at, login, user_id, actor, kind, ip, detail)
             VALUES ($1::timestamptz, $2, $3, $4, $5, $6, $7)",
        )
        .bind(ts_text(Timestamp::now()))
        .bind(a.login)
        .bind(a.user_id)
        .bind(a.actor)
        .bind(a.kind)
        .bind(a.ip)
        .bind(a.detail)
        .execute(&self.pg)
        .await?;
        Ok(())
    }

    /// Newest first.
    pub async fn audit_log(&self, limit: usize) -> Result<Vec<AuditRow>> {
        let rows = sqlx::query(
            "SELECT to_json(at)#>>'{}' AS at, login, actor, kind, ip, detail FROM auth_audit ORDER BY at DESC, id DESC LIMIT $1",
        )
        .bind(limit as i64)
        .fetch_all(&self.pg)
        .await?;
        rows.iter()
            .map(|r| {
                Ok(AuditRow {
                    at: parse_ts(r, "at")?,
                    login: r.try_get("login")?,
                    actor: r.try_get("actor")?,
                    kind: r.try_get("kind")?,
                    ip: r.try_get("ip")?,
                    detail: r.try_get("detail")?,
                })
            })
            .collect()
    }
}
