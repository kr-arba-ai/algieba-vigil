//! Aegis rule switches and per-rule numbers, in PostgreSQL.

use serde::Serialize;
use sqlx::Row;
use vigil_common::Timestamp;
use vigil_common::alert::Alert;
use vigil_common::ids::EventId;

use crate::meta::alert_row;
use crate::{Result, Store, StoreError};

/// Numbers for one alert rule id (Suricata gives one per signature; the
/// server sums them per catalog entry).
#[derive(Debug, Clone, Default, Serialize)]
pub struct RuleStat {
    pub rule_id: String,
    /// Alerts in the recent window (`recent_days`).
    pub alerts_recent: u64,
    pub last_alert: Option<Timestamp>,
    /// Events this rule contributed to that analysts closed, over the
    /// longer window (`verdict_days`), and how many were false positives.
    pub closed_events: u64,
    pub false_positives: u64,
}

impl Store {
    /// Rule ids switched off.
    pub async fn disabled_rules(&self) -> Result<Vec<String>> {
        let rows = sqlx::query("SELECT rule_id FROM rule_settings WHERE NOT enabled").fetch_all(&self.pg).await?;
        rows.iter().map(|r| Ok(r.try_get::<String, _>("rule_id")?)).collect()
    }

    pub async fn set_rule_enabled(&self, rule_id: &str, enabled: bool, by: &str) -> Result<()> {
        sqlx::query(
            "INSERT INTO rule_settings (rule_id, enabled, updated_at, updated_by) VALUES ($1, $2, now(), $3)
             ON CONFLICT (rule_id) DO UPDATE SET enabled = EXCLUDED.enabled, updated_at = now(), updated_by = EXCLUDED.updated_by",
        )
        .bind(rule_id)
        .bind(enabled)
        .bind(by)
        .execute(&self.pg)
        .await?;
        Ok(())
    }

    pub async fn rule_stats(&self, recent_days: u32, verdict_days: u32) -> Result<Vec<RuleStat>> {
        let rows = sqlx::query(
            "WITH recent AS (
                SELECT rule_id, count(*) AS n, to_json(max(detected_at))#>>'{}' AS last_alert
                FROM alerts WHERE detected_at > now() - make_interval(days => $1) GROUP BY rule_id
             ), verdicts AS (
                SELECT a.rule_id,
                       count(DISTINCT e.id) FILTER (WHERE e.doc->>'resolution' IS NOT NULL) AS closed,
                       count(DISTINCT e.id) FILTER (WHERE e.doc->>'resolution' = 'false_positive') AS fp
                FROM alerts a JOIN events e ON e.id = a.event_id
                WHERE a.detected_at > now() - make_interval(days => $2) GROUP BY a.rule_id
             )
             SELECT coalesce(r.rule_id, v.rule_id) AS rule_id, coalesce(r.n, 0) AS n, r.last_alert,
                    coalesce(v.closed, 0) AS closed, coalesce(v.fp, 0) AS fp
             FROM recent r FULL JOIN verdicts v ON v.rule_id = r.rule_id",
        )
        .bind(recent_days as i32)
        .bind(verdict_days as i32)
        .fetch_all(&self.pg)
        .await?;
        rows.iter()
            .map(|r| {
                let last: Option<String> = r.try_get("last_alert")?;
                Ok(RuleStat {
                    rule_id: r.try_get("rule_id")?,
                    alerts_recent: r.try_get::<i64, _>("n")? as u64,
                    last_alert: last
                        .map(|t| t.parse::<Timestamp>().map_err(|e| StoreError::Data(e.to_string())))
                        .transpose()?,
                    closed_events: r.try_get::<i64, _>("closed")? as u64,
                    false_positives: r.try_get::<i64, _>("fp")? as u64,
                })
            })
            .collect()
    }

    /// Latest alerts of one rule id (or every id with this prefix).
    pub async fn rule_alerts(&self, rule_id_prefix: &str, exact: bool, limit: u32) -> Result<Vec<(Alert, EventId)>> {
        let rows = sqlx::query(
            "SELECT doc, event_id FROM alerts
             WHERE (CASE WHEN $2 THEN rule_id = $1 ELSE starts_with(rule_id, $1) END)
             ORDER BY detected_at DESC LIMIT $3",
        )
        .bind(rule_id_prefix)
        .bind(exact)
        .bind(limit as i64)
        .fetch_all(&self.pg)
        .await?;
        rows.into_iter().map(alert_row).collect()
    }
}
