//! Alerts and events in PostgreSQL. Writes are upserts: detection updates
//! an alert in place while its window is open, and an event every time an
//! alert joins it.

use sqlx::Row;
use sqlx::postgres::PgRow;
use sqlx::types::Json;
use vigil_common::alert::Alert;
use vigil_common::event::{Event, EventActivity};
use vigil_common::Timestamp;
use vigil_common::ids::EventId;

use crate::{Result, Store, StoreError, ts_text};

#[derive(Debug, Clone, Copy, Default, serde::Serialize)]
pub struct MetaCounts {
    pub alerts: u64,
    pub events: u64,
    pub open_events: u64,
}

impl Store {
    /// Upserts an event. An older copy never overwrites a newer one.
    pub async fn save_event(&self, event: &Event, group_key: &str) -> Result<()> {
        sqlx::query(
            "INSERT INTO events (id, title, status, risk_score, group_key, first_seen, last_seen, created_at, updated_at, doc)
             VALUES ($1, $2, $3, $4, $5, $6::timestamptz, $7::timestamptz, $8::timestamptz, $9::timestamptz, $10)
             ON CONFLICT (id) DO UPDATE SET
               title = EXCLUDED.title, status = EXCLUDED.status, risk_score = EXCLUDED.risk_score,
               first_seen = EXCLUDED.first_seen, last_seen = EXCLUDED.last_seen,
               updated_at = EXCLUDED.updated_at, doc = EXCLUDED.doc
             WHERE events.updated_at <= EXCLUDED.updated_at",
        )
        .bind(event.id.0 as i64)
        .bind(&event.title)
        .bind(enum_text(&event.status)?)
        .bind(event.score().value() as i16)
        .bind(group_key)
        .bind(ts_text(event.first_seen))
        .bind(ts_text(event.last_seen))
        .bind(ts_text(event.created_at))
        .bind(ts_text(event.updated_at))
        .bind(Json(event))
        .execute(&self.pg)
        .await?;
        Ok(())
    }

    /// Upserts an alert. Its event must be saved first.
    pub async fn save_alert(&self, alert: &Alert, event_id: EventId) -> Result<()> {
        sqlx::query(
            "INSERT INTO alerts (id, event_id, rule_id, level, group_key, detected_at, first_seen, last_seen, doc)
             VALUES ($1, $2, $3, $4, $5, $6::timestamptz, $7::timestamptz, $8::timestamptz, $9)
             ON CONFLICT (id) DO UPDATE SET
               event_id = EXCLUDED.event_id, last_seen = EXCLUDED.last_seen, doc = EXCLUDED.doc
             WHERE alerts.last_seen <= EXCLUDED.last_seen",
        )
        .bind(alert.id.0)
        .bind(event_id.0 as i64)
        .bind(&alert.rule.id.0)
        .bind(enum_text(&alert.rule.level)?)
        .bind(&alert.group_key)
        .bind(ts_text(alert.detected_at))
        .bind(ts_text(alert.first_seen))
        .bind(ts_text(alert.last_seen))
        .bind(Json(alert))
        .execute(&self.pg)
        .await?;
        Ok(())
    }

    /// Writes an analyst's change (status, owner, resolution) to an existing
    /// event. Unlike [`Store::save_event`] it never inserts.
    pub async fn update_event(&self, event: &Event) -> Result<bool> {
        let done = sqlx::query(
            "UPDATE events SET status = $2, risk_score = $3, updated_at = $4::timestamptz, doc = $5
             WHERE id = $1 AND updated_at <= $4::timestamptz",
        )
        .bind(event.id.0 as i64)
        .bind(enum_text(&event.status)?)
        .bind(event.score().value() as i16)
        .bind(ts_text(event.updated_at))
        .bind(Json(event))
        .execute(&self.pg)
        .await?;
        Ok(done.rows_affected() == 1)
    }

    pub async fn add_activity(&self, a: &EventActivity) -> Result<()> {
        sqlx::query(
            "INSERT INTO event_activities (event_id, at, actor, kind, message)
             VALUES ($1, $2::timestamptz, $3, $4, $5)",
        )
        .bind(a.event_id.0 as i64)
        .bind(ts_text(a.at))
        .bind(&a.actor)
        .bind(enum_text(&a.kind)?)
        .bind(&a.message)
        .execute(&self.pg)
        .await?;
        Ok(())
    }

    /// Oldest first.
    pub async fn activities(&self, id: EventId) -> Result<Vec<EventActivity>> {
        let rows = sqlx::query(
            "SELECT to_json(at)#>>'{}' AS at, actor, kind, message FROM event_activities
             WHERE event_id = $1 ORDER BY at, id",
        )
        .bind(id.0 as i64)
        .fetch_all(&self.pg)
        .await?;
        rows.iter()
            .map(|r| {
                let at: String = r.try_get("at")?;
                let kind: String = r.try_get("kind")?;
                Ok(EventActivity {
                    event_id: id,
                    at: at.parse().map_err(|e| StoreError::Data(format!("activity time `{at}`: {e}")))?,
                    actor: r.try_get("actor")?,
                    kind: serde_json::from_value(serde_json::Value::String(kind))?,
                    message: r.try_get("message")?,
                })
            })
            .collect()
    }

    /// Newest first, with the event each alert belongs to.
    pub async fn alerts(&self, limit: usize) -> Result<Vec<(Alert, EventId)>> {
        let rows = sqlx::query("SELECT doc, event_id FROM alerts ORDER BY detected_at DESC LIMIT $1")
            .bind(limit as i64)
            .fetch_all(&self.pg)
            .await?;
        rows.into_iter().map(alert_row).collect()
    }

    /// Newest activity first.
    pub async fn events(&self, limit: usize) -> Result<Vec<Event>> {
        let rows = sqlx::query("SELECT doc FROM events ORDER BY last_seen DESC LIMIT $1")
            .bind(limit as i64)
            .fetch_all(&self.pg)
            .await?;
        rows.iter().map(event_doc).collect()
    }

    /// The event and its alerts (oldest first).
    pub async fn event(&self, id: EventId) -> Result<Option<(Event, Vec<(Alert, EventId)>)>> {
        let Some(row) = sqlx::query("SELECT doc FROM events WHERE id = $1")
            .bind(id.0 as i64)
            .fetch_optional(&self.pg)
            .await?
        else {
            return Ok(None);
        };
        let event = event_doc(&row)?;
        let alerts = sqlx::query("SELECT doc, event_id FROM alerts WHERE event_id = $1 ORDER BY detected_at")
            .bind(id.0 as i64)
            .fetch_all(&self.pg)
            .await?
            .into_iter()
            .map(alert_row)
            .collect::<Result<Vec<_>>>()?;
        Ok(Some((event, alerts)))
    }

    /// For restarting the grouper: open events active within `window_secs`
    /// with their group keys, and the highest event number used.
    pub async fn recent_open_events(&self, window_secs: u64) -> Result<(Vec<(Event, String)>, u64)> {
        let rows = sqlx::query(
            "SELECT doc, group_key FROM events
             WHERE status <> 'closed' AND last_seen > now() - make_interval(secs => $1)",
        )
        .bind(window_secs as f64)
        .fetch_all(&self.pg)
        .await?;
        let recent = rows
            .iter()
            .map(|r| Ok((event_doc(r)?, r.try_get::<String, _>("group_key")?)))
            .collect::<Result<Vec<_>>>()?;
        let max: Option<i64> = sqlx::query_scalar("SELECT max(id) FROM events").fetch_one(&self.pg).await?;
        Ok((recent, max.unwrap_or(0) as u64))
    }

    /// Alerts per hour for the last `hours` hours, oldest first. Hours with
    /// no alerts are left out; the caller fills the gaps.
    pub async fn alerts_per_hour(&self, hours: u32) -> Result<Vec<(Timestamp, u64)>> {
        let rows = sqlx::query(
            "SELECT to_json(date_trunc('hour', detected_at))#>>'{}' AS hour, count(*) AS n FROM alerts
             WHERE detected_at > now() - make_interval(hours => $1)
             GROUP BY 1 ORDER BY 1",
        )
        .bind(hours as i32)
        .fetch_all(&self.pg)
        .await?;
        rows.iter()
            .map(|r| {
                let hour: String = r.try_get("hour")?;
                let hour = hour.parse::<Timestamp>().map_err(|e| StoreError::Data(e.to_string()))?;
                Ok((hour, r.try_get::<i64, _>("n")? as u64))
            })
            .collect()
    }

    pub async fn meta_counts(&self) -> Result<MetaCounts> {
        let row = sqlx::query(
            "SELECT (SELECT count(*) FROM alerts) AS alerts,
                    (SELECT count(*) FROM events) AS events,
                    (SELECT count(*) FROM events WHERE status <> 'closed') AS open_events",
        )
        .fetch_one(&self.pg)
        .await?;
        Ok(MetaCounts {
            alerts: row.try_get::<i64, _>("alerts")? as u64,
            events: row.try_get::<i64, _>("events")? as u64,
            open_events: row.try_get::<i64, _>("open_events")? as u64,
        })
    }
}

pub(crate) fn alert_row(r: PgRow) -> Result<(Alert, EventId)> {
    Ok((r.try_get::<Json<Alert>, _>("doc")?.0, EventId(r.try_get::<i64, _>("event_id")? as u64)))
}

fn event_doc(r: &PgRow) -> Result<Event> {
    Ok(r.try_get::<Json<Event>, _>("doc")?.0)
}

/// The serde name of a unit enum variant (`"closed"`, `"high"`).
fn enum_text<T: serde::Serialize>(v: &T) -> Result<String> {
    match serde_json::to_value(v)? {
        serde_json::Value::String(s) => Ok(s),
        other => Err(StoreError::Data(format!("expected a unit variant, got {other}"))),
    }
}
