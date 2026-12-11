//! SOAR response actions in PostgreSQL. The same table is the command
//! queue: an agent's next commands are its rows in status `approved`.
//! State changes are guarded updates (`WHERE status = ...`), so two analysts
//! clicking at once, or an agent reporting twice, change a row only once.

use serde::Serialize;
use sqlx::Row;
use sqlx::postgres::PgRow;
use sqlx::types::Json;
use vigil_common::Timestamp;
use vigil_common::command::{ActionStatus, COMMAND_TTL_SECS, ResponseAction};
use vigil_common::ids::{AgentId, AlertId, CommandId, EventId};

use crate::{Result, Store, StoreError, ts_text};

#[derive(Debug, Clone, Serialize)]
pub struct ActionRecord {
    pub id: CommandId,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub event_id: Option<EventId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub alert_id: Option<AlertId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub playbook_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub playbook_title: Option<String>,
    pub agent_id: AgentId,
    pub hostname: String,
    pub action: ResponseAction,
    pub target: String,
    pub status: ActionStatus,
    pub reason: String,
    pub proposed_at: Timestamp,
    pub decided_by: Option<String>,
    pub decided_at: Option<Timestamp>,
    pub sent_at: Option<Timestamp>,
    pub finished_at: Option<Timestamp>,
    pub detail: Option<String>,
    pub active_until: Option<Timestamp>,
    pub released_at: Option<Timestamp>,
    pub parent_id: Option<CommandId>,
}

impl ActionRecord {
    /// A new action. Unblocks and other no-approval actions start `approved`.
    pub fn new(agent_id: AgentId, hostname: &str, action: ResponseAction, reason: String, now: Timestamp) -> Self {
        let status = if action.needs_approval() { ActionStatus::Proposed } else { ActionStatus::Approved };
        Self {
            id: CommandId::new(),
            event_id: None,
            alert_id: None,
            playbook_id: None,
            playbook_title: None,
            agent_id,
            hostname: hostname.into(),
            target: action.target(),
            action,
            status,
            reason,
            proposed_at: now,
            decided_by: None,
            decided_at: None,
            sent_at: None,
            finished_at: None,
            detail: None,
            active_until: None,
            released_at: None,
            parent_id: None,
        }
    }

    /// A block the host is enforcing right now.
    pub fn in_force(&self, now: Timestamp) -> bool {
        self.status == ActionStatus::Succeeded
            && self.released_at.is_none()
            && matches!(self.action, ResponseAction::BlockIp { .. })
            && self.active_until.is_some_and(|t| t > now)
    }

    /// When the agent must have picked it up.
    pub fn expires_at(&self) -> Timestamp {
        let base = self.decided_at.unwrap_or(self.proposed_at);
        base.checked_add(jiff::SignedDuration::from_secs(COMMAND_TTL_SECS)).unwrap_or(base)
    }
}

/// Columns of [`ActionRecord`], timestamps as RFC 3339 text.
macro_rules! cols {
    () => {
        "id, event_id, alert_id, playbook_id, playbook_title, agent_id, hostname, action, target, status, reason,
         to_json(proposed_at)#>>'{}' AS proposed_at, decided_by, to_json(decided_at)#>>'{}' AS decided_at,
         to_json(sent_at)#>>'{}' AS sent_at, to_json(finished_at)#>>'{}' AS finished_at, detail,
         to_json(active_until)#>>'{}' AS active_until, to_json(released_at)#>>'{}' AS released_at, parent_id"
    };
}

fn row(r: &PgRow) -> Result<ActionRecord> {
    let ts = |col: &str| -> Result<Option<Timestamp>> {
        let s: Option<String> = r.try_get(col)?;
        s.map(|s| s.parse().map_err(|e| StoreError::Data(format!("{col} `{s}`: {e}")))).transpose()
    };
    let status: String = r.try_get("status")?;
    Ok(ActionRecord {
        id: CommandId(r.try_get("id")?),
        event_id: r.try_get::<Option<i64>, _>("event_id")?.map(|n| EventId(n as u64)),
        alert_id: r.try_get::<Option<uuid::Uuid>, _>("alert_id")?.map(AlertId),
        playbook_id: r.try_get("playbook_id")?,
        playbook_title: r.try_get("playbook_title")?,
        agent_id: AgentId(r.try_get("agent_id")?),
        hostname: r.try_get("hostname")?,
        action: r.try_get::<Json<ResponseAction>, _>("action")?.0,
        target: r.try_get("target")?,
        status: ActionStatus::parse(&status).ok_or_else(|| StoreError::Data(format!("action status `{status}`")))?,
        reason: r.try_get("reason")?,
        proposed_at: ts("proposed_at")?.ok_or_else(|| StoreError::Data("proposed_at is null".into()))?,
        decided_by: r.try_get("decided_by")?,
        decided_at: ts("decided_at")?,
        sent_at: ts("sent_at")?,
        finished_at: ts("finished_at")?,
        detail: r.try_get("detail")?,
        active_until: ts("active_until")?,
        released_at: ts("released_at")?,
        parent_id: r.try_get::<Option<uuid::Uuid>, _>("parent_id")?.map(CommandId),
    })
}

fn rows(rs: Vec<PgRow>) -> Result<Vec<ActionRecord>> {
    rs.iter().map(row).collect()
}

impl Store {
    pub async fn insert_action(&self, a: &ActionRecord) -> Result<()> {
        sqlx::query(
            "INSERT INTO response_actions (id, event_id, alert_id, playbook_id, playbook_title, agent_id, hostname,
                 action, target, status, reason, proposed_at, decided_by, decided_at, parent_id)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12::timestamptz, $13, $14::timestamptz, $15)",
        )
        .bind(a.id.0)
        .bind(a.event_id.map(|e| e.0 as i64))
        .bind(a.alert_id.map(|x| x.0))
        .bind(&a.playbook_id)
        .bind(&a.playbook_title)
        .bind(a.agent_id.0)
        .bind(&a.hostname)
        .bind(Json(&a.action))
        .bind(&a.target)
        .bind(a.status.as_str())
        .bind(&a.reason)
        .bind(ts_text(a.proposed_at))
        .bind(&a.decided_by)
        .bind(a.decided_at.map(ts_text))
        .bind(a.parent_id.map(|x| x.0))
        .execute(&self.pg)
        .await?;
        Ok(())
    }

    /// Is the same action already waiting, on its way, or in force on this agent?
    pub async fn action_open(&self, agent_id: AgentId, kind: &str, target: &str) -> Result<bool> {
        let row = sqlx::query(
            "SELECT EXISTS (SELECT 1 FROM response_actions
               WHERE agent_id = $1 AND action->>'type' = $2 AND target = $3
                 AND (status IN ('proposed', 'approved', 'sent')
                      OR (status = 'succeeded' AND released_at IS NULL AND active_until > now()))) AS open",
        )
        .bind(agent_id.0)
        .bind(kind)
        .bind(target)
        .fetch_one(&self.pg)
        .await?;
        Ok(row.try_get("open")?)
    }

    /// Newest first; only one event's when `event` is set.
    pub async fn actions(&self, event: Option<EventId>, limit: u32) -> Result<Vec<ActionRecord>> {
        let rs = sqlx::query(concat!(
            "SELECT ",
            cols!(),
            " FROM response_actions WHERE ($1::bigint IS NULL OR event_id = $1) ORDER BY proposed_at DESC LIMIT $2"
        ))
        .bind(event.map(|e| e.0 as i64))
        .bind(i64::from(limit))
        .fetch_all(&self.pg)
        .await?;
        rows(rs)
    }

    pub async fn action(&self, id: CommandId) -> Result<Option<ActionRecord>> {
        let r = sqlx::query(concat!("SELECT ", cols!(), " FROM response_actions WHERE id = $1"))
            .bind(id.0)
            .fetch_optional(&self.pg)
            .await?;
        r.as_ref().map(row).transpose()
    }

    /// Approves or declines a proposed action. `None` if it was not
    /// `proposed` any more (someone else decided first).
    pub async fn decide_action(&self, id: CommandId, approve: bool, by: &str, now: Timestamp) -> Result<Option<ActionRecord>> {
        let status = if approve { ActionStatus::Approved } else { ActionStatus::Declined };
        let r = sqlx::query(concat!(
            "UPDATE response_actions SET status = $2, decided_by = $3, decided_at = $4::timestamptz
             WHERE id = $1 AND status = 'proposed' RETURNING ",
            cols!()
        ))
        .bind(id.0)
        .bind(status.as_str())
        .bind(by)
        .bind(ts_text(now))
        .fetch_optional(&self.pg)
        .await?;
        r.as_ref().map(row).transpose()
    }

    /// Approved actions nobody picked up within the TTL become `expired`.
    pub async fn expire_actions(&self, now: Timestamp) -> Result<Vec<ActionRecord>> {
        let rs = sqlx::query(concat!(
            "UPDATE response_actions SET status = 'expired', finished_at = $1::timestamptz,
                 detail = '에이전트가 제시간에 가져가지 않았습니다'
             WHERE status = 'approved' AND decided_at < $1::timestamptz - make_interval(secs => $2)
             RETURNING ",
            cols!()
        ))
        .bind(ts_text(now))
        .bind(COMMAND_TTL_SECS as f64)
        .fetch_all(&self.pg)
        .await?;
        rows(rs)
    }

    /// Hands an agent its approved commands and marks them `sent`.
    pub async fn take_commands(&self, agent_id: AgentId, now: Timestamp) -> Result<Vec<ActionRecord>> {
        let rs = sqlx::query(concat!(
            "UPDATE response_actions SET status = 'sent', sent_at = $2::timestamptz
             WHERE agent_id = $1 AND status = 'approved' RETURNING ",
            cols!()
        ))
        .bind(agent_id.0)
        .bind(ts_text(now))
        .fetch_all(&self.pg)
        .await?;
        rows(rs)
    }

    /// Records the agent's result for a `sent` command. A successful block
    /// is in force until `finished_at + duration`. `None` if the command was
    /// not this agent's or already finished.
    pub async fn finish_action(
        &self,
        id: CommandId,
        agent_id: AgentId,
        status: ActionStatus,
        detail: &str,
        at: Timestamp,
    ) -> Result<Option<ActionRecord>> {
        let r = sqlx::query(concat!(
            "UPDATE response_actions SET status = $3, detail = $4, finished_at = $5::timestamptz,
                 active_until = CASE WHEN $3 = 'succeeded' AND action->>'type' = 'block_ip'
                     THEN $5::timestamptz + make_interval(secs => (action->>'duration_secs')::double precision)
                     ELSE NULL END
             WHERE id = $1 AND agent_id = $2 AND status = 'sent' RETURNING ",
            cols!()
        ))
        .bind(id.0)
        .bind(agent_id.0)
        .bind(status.as_str())
        .bind(detail)
        .bind(ts_text(at))
        .fetch_optional(&self.pg)
        .await?;
        r.as_ref().map(row).transpose()
    }

    /// Marks a block lifted (its unblock succeeded).
    pub async fn mark_released(&self, block: CommandId, at: Timestamp) -> Result<()> {
        sqlx::query("UPDATE response_actions SET released_at = $2::timestamptz WHERE id = $1 AND released_at IS NULL")
            .bind(block.0)
            .bind(ts_text(at))
            .execute(&self.pg)
            .await?;
        Ok(())
    }
}
