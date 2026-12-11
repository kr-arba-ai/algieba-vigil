//! Normalized logs in ClickHouse.

use clickhouse::Row;
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use vigil_common::Timestamp;
use vigil_common::ids::LogId;
use vigil_common::log::{LogRecord, Outcome};

use crate::{Result, Store, StoreError};

#[derive(Row, Serialize, Deserialize)]
struct LogRow {
    #[serde(with = "clickhouse::serde::uuid")]
    id: Uuid,
    /// DateTime64(6): microseconds since the epoch.
    ts: i64,
    ingested_at: i64,
    #[serde(with = "clickhouse::serde::uuid")]
    agent_id: Uuid,
    dataset: String,
    host_name: String,
    action: String,
    outcome: String,
    user_name: String,
    source_ip: String,
    original: String,
    doc: String,
}

impl LogRow {
    fn from_record(r: &LogRecord) -> Result<Self> {
        Ok(Self {
            id: r.id.0,
            ts: r.timestamp.as_microsecond(),
            ingested_at: r.ingested_at.as_microsecond(),
            agent_id: r.agent.id.0,
            dataset: r.event.dataset.clone(),
            host_name: r.host.name.clone(),
            action: r.event.action.clone().unwrap_or_default(),
            outcome: match r.event.outcome {
                Some(Outcome::Success) => "success",
                Some(Outcome::Failure) => "failure",
                Some(Outcome::Unknown) => "unknown",
                None => "",
            }
            .into(),
            user_name: r.user.as_ref().map(|u| u.name.clone()).unwrap_or_default(),
            source_ip: r.source.as_ref().and_then(|s| s.ip).map(|ip| ip.to_string()).unwrap_or_default(),
            original: r.event.original.clone().unwrap_or_default(),
            doc: serde_json::to_string(r)?,
        })
    }
}

/// Filters for log search. Empty fields match everything.
#[derive(Debug, Default, Clone)]
pub struct LogFilter {
    pub action: Option<String>,
    pub source_ip: Option<String>,
    pub host: Option<String>,
    /// `event.dataset`, e.g. `suricata.eve`.
    pub dataset: Option<String>,
    pub user: Option<String>,
    /// Case-insensitive substring of the raw original line.
    pub text: Option<String>,
    /// `@timestamp` lower bound (inclusive).
    pub since: Option<Timestamp>,
    /// `@timestamp` upper bound (exclusive).
    pub until: Option<Timestamp>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SourceStats {
    pub hostname: String,
    pub dataset: String,
    pub agent_id: String,
    pub count: u64,
    pub last_seen: Timestamp,
}

#[derive(Debug, Clone, Serialize)]
pub struct LogStats {
    pub total: u64,
    /// Records a parser recognized (have `event.action`).
    pub parsed: u64,
    /// Received in the last 5 minutes (ingest rate).
    pub last_5m: u64,
    pub sources: Vec<SourceStats>,
}

#[derive(Row, Deserialize)]
struct SourceRow {
    host_name: String,
    dataset: String,
    agent_id: String,
    count: u64,
    last_seen: i64,
}

#[derive(Row, Deserialize)]
struct DocRow {
    doc: String,
}

impl Store {
    pub async fn insert_logs(&self, records: &[LogRecord]) -> Result<()> {
        if records.is_empty() {
            return Ok(());
        }
        let mut insert = self.ch.insert::<LogRow>("logs").await?;
        for r in records {
            insert.write(&LogRow::from_record(r)?).await?;
        }
        insert.end().await?;
        Ok(())
    }

    /// Newest first.
    pub async fn logs(&self, filter: &LogFilter, limit: usize) -> Result<Vec<LogRecord>> {
        let mut sql = String::from("SELECT doc FROM logs WHERE 1");
        let mut binds = Vec::new();
        let exact = [
            ("action", &filter.action),
            ("source_ip", &filter.source_ip),
            ("host_name", &filter.host),
            ("dataset", &filter.dataset),
            ("user_name", &filter.user),
        ];
        for (col, val) in exact {
            if let Some(v) = val {
                sql.push_str(&format!(" AND {col} = ?"));
                binds.push(v.clone());
            }
        }
        if let Some(t) = &filter.text {
            sql.push_str(" AND positionCaseInsensitiveUTF8(original, ?) > 0");
            binds.push(t.clone());
        }
        let mut times = Vec::new();
        if let Some(t) = filter.since {
            sql.push_str(" AND ts >= fromUnixTimestamp64Micro(?)");
            times.push(t.as_microsecond());
        }
        if let Some(t) = filter.until {
            sql.push_str(" AND ts < fromUnixTimestamp64Micro(?)");
            times.push(t.as_microsecond());
        }
        sql.push_str(" ORDER BY ts DESC, ingested_at DESC LIMIT ?");
        let mut q = self.ch.query(&sql);
        for b in binds {
            q = q.bind(b);
        }
        for t in times {
            q = q.bind(t);
        }
        let rows = q.bind(limit as u64).fetch_all::<DocRow>().await?;
        rows.iter().map(|r| serde_json::from_str(&r.doc).map_err(StoreError::from)).collect()
    }

    /// Logs with these ids, newest first (alert evidence).
    pub async fn logs_by_ids(&self, ids: &[LogId], limit: usize) -> Result<Vec<LogRecord>> {
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let ids: Vec<String> = ids.iter().map(|i| i.to_string()).collect();
        let rows = self
            .ch
            .query("SELECT doc FROM logs WHERE has(?, toString(id)) ORDER BY ts DESC LIMIT ?")
            .bind(ids)
            .bind(limit as u64)
            .fetch_all::<DocRow>()
            .await?;
        rows.iter().map(|r| serde_json::from_str(&r.doc).map_err(StoreError::from)).collect()
    }

    pub async fn log_stats(&self) -> Result<LogStats> {
        let rows = self
            .ch
            .query(
                "SELECT host_name, dataset, toString(argMax(agent_id, ingested_at)) AS agent_id, \
                 count() AS count, toInt64(toUnixTimestamp64Micro(max(ingested_at))) AS last_seen \
                 FROM logs GROUP BY host_name, dataset ORDER BY host_name, dataset",
            )
            .fetch_all::<SourceRow>()
            .await?;
        let parsed: u64 = self.ch.query("SELECT count() FROM logs WHERE action != ''").fetch_one().await?;
        let last_5m: u64 = self
            .ch
            .query("SELECT count() FROM logs WHERE ingested_at > now64(6) - INTERVAL 5 MINUTE")
            .fetch_one()
            .await?;
        let sources = rows
            .into_iter()
            .map(|r| {
                Ok(SourceStats {
                    hostname: r.host_name,
                    dataset: r.dataset,
                    agent_id: r.agent_id,
                    count: r.count,
                    last_seen: Timestamp::from_microsecond(r.last_seen).map_err(|e| StoreError::Data(e.to_string()))?,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        Ok(LogStats { total: sources.iter().map(|s| s.count).sum(), parsed, last_5m, sources })
    }
}
