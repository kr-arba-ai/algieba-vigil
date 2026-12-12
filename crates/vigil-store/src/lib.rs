//! Storage: normalized logs in ClickHouse ([`logs`]), alerts and events in
//! PostgreSQL ([`meta`]). Schemas are applied on [`Store::connect`]:
//! ClickHouse with `CREATE TABLE IF NOT EXISTS`, Postgres with sqlx
//! migrations from `migrations/`.

pub mod actions;
pub mod agents;
pub mod auth;
pub mod logs;
pub mod meta;
pub mod rules;
pub mod vulns;

use std::time::Duration;

use sqlx::postgres::{PgPool, PgPoolOptions};
use tracing::info;

pub use actions::ActionRecord;
pub use agents::AgentRecord;
pub use auth::{AuditEntry, AuditRow, NewSession, NewUser, Role, User, UserUpdate};
pub use logs::{LogFilter, LogStats, SourceStats};
pub use rules::RuleStat;
pub use vulns::{CveIntel, HostInventory, HostVuln, NewAdvisory};

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("postgres: {0}")]
    Postgres(#[from] sqlx::Error),
    #[error("postgres migration: {0}")]
    Migrate(#[from] sqlx::migrate::MigrateError),
    #[error("clickhouse: {0}")]
    ClickHouse(#[from] clickhouse::error::Error),
    #[error("json: {0}")]
    Json(#[from] serde_json::Error),
    #[error("bad stored value: {0}")]
    Data(String),
}

pub type Result<T, E = StoreError> = std::result::Result<T, E>;

/// Connection settings. The server reads them from `VIGIL_*` environment
/// variables for now; `vigil.toml` `[storage]` later.
#[derive(Debug, Clone)]
pub struct StoreConfig {
    /// `postgres://user:pass@host:5432/vigil`
    pub postgres_url: String,
    /// `http://host:8123`
    pub clickhouse_url: String,
    pub clickhouse_user: String,
    pub clickhouse_password: String,
    pub clickhouse_database: String,
    pub log_retention_days: u16,
}

#[derive(Clone)]
pub struct Store {
    pg: PgPool,
    ch: clickhouse::Client,
}

impl Store {
    pub async fn connect(cfg: &StoreConfig) -> Result<Self> {
        let pg = PgPoolOptions::new()
            .max_connections(8)
            .acquire_timeout(Duration::from_secs(5))
            .connect(&cfg.postgres_url)
            .await?;
        sqlx::migrate!("./migrations").run(&pg).await?;

        let ch = clickhouse::Client::default()
            .with_url(&cfg.clickhouse_url)
            .with_user(&cfg.clickhouse_user)
            .with_password(&cfg.clickhouse_password)
            .with_database(&cfg.clickhouse_database);
        let ddl = include_str!("../schema/clickhouse.sql")
            .replace("{retention_days}", &cfg.log_retention_days.max(1).to_string());
        ch.query(&ddl).execute().await?;

        info!(clickhouse = %cfg.clickhouse_url, "storage ready");
        Ok(Self { pg, ch })
    }
}

/// Postgres and the store agree on RFC 3339 text for timestamps, which keeps
/// sqlx free of a date crate feature: values are bound as text and cast.
pub(crate) fn ts_text(t: vigil_common::Timestamp) -> String {
    t.to_string()
}
