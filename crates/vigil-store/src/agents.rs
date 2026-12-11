//! Agent registry in PostgreSQL, kept current by heartbeats.

use serde::Serialize;
use sqlx::Row;
use vigil_common::Timestamp;
use vigil_common::heartbeat::Heartbeat;

use crate::{Result, Store, StoreError, ts_text};

/// An agent as the server last heard from it.
#[derive(Debug, Clone, Serialize)]
pub struct AgentRecord {
    pub agent_id: String,
    pub hostname: String,
    pub version: String,
    pub os: String,
    pub datasets: Vec<String>,
    pub spool_pending: u64,
    /// Runs SOAR response commands (`[response] enabled`).
    pub response: bool,
    pub started_at: Timestamp,
    pub first_seen: Timestamp,
    pub last_heartbeat: Timestamp,
}

impl Store {
    pub async fn record_heartbeat(&self, hb: &Heartbeat, at: Timestamp) -> Result<()> {
        sqlx::query(
            "INSERT INTO agents (agent_id, hostname, version, os, datasets, spool_pending, started_at, first_seen, last_heartbeat, response)
             VALUES ($1, $2, $3, $4, $5, $6, $7::timestamptz, $8::timestamptz, $8::timestamptz, $9)
             ON CONFLICT (agent_id) DO UPDATE SET
               hostname = EXCLUDED.hostname, version = EXCLUDED.version, os = EXCLUDED.os,
               datasets = EXCLUDED.datasets, spool_pending = EXCLUDED.spool_pending,
               started_at = EXCLUDED.started_at, last_heartbeat = EXCLUDED.last_heartbeat,
               response = EXCLUDED.response",
        )
        .bind(hb.agent_id.0)
        .bind(&hb.hostname)
        .bind(&hb.version)
        .bind(&hb.os)
        .bind(&hb.datasets)
        .bind(hb.spool_pending as i64)
        .bind(ts_text(hb.started_at))
        .bind(ts_text(at))
        .bind(hb.response)
        .execute(&self.pg)
        .await?;
        Ok(())
    }

    /// All agents that ever sent a heartbeat, by host name.
    pub async fn agents(&self) -> Result<Vec<AgentRecord>> {
        let rows = sqlx::query(
            "SELECT agent_id::text AS agent_id, hostname, version, os, datasets, spool_pending, response,
                    to_json(started_at)#>>'{}' AS started_at, to_json(first_seen)#>>'{}' AS first_seen,
                    to_json(last_heartbeat)#>>'{}' AS last_heartbeat
             FROM agents ORDER BY hostname, agent_id",
        )
        .fetch_all(&self.pg)
        .await?;
        let ts = |r: &sqlx::postgres::PgRow, col: &str| -> Result<Timestamp> {
            let s: String = r.try_get(col)?;
            s.parse().map_err(|e| StoreError::Data(format!("{col} `{s}`: {e}")))
        };
        rows.iter()
            .map(|r| {
                Ok(AgentRecord {
                    agent_id: r.try_get("agent_id")?,
                    hostname: r.try_get("hostname")?,
                    version: r.try_get("version")?,
                    os: r.try_get("os")?,
                    datasets: r.try_get("datasets")?,
                    spool_pending: r.try_get::<i64, _>("spool_pending")? as u64,
                    response: r.try_get("response")?,
                    started_at: ts(r, "started_at")?,
                    first_seen: ts(r, "first_seen")?,
                    last_heartbeat: ts(r, "last_heartbeat")?,
                })
            })
            .collect()
    }
}
