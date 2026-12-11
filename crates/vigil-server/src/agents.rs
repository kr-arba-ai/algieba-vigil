//! Agent liveness.
//!
//! - `POST /api/v1/heartbeat`: an agent says it is alive (every minute).
//! - `GET /api/v1/agents`: every known agent with its status. Liveness comes
//!   from heartbeats only; the last log time is shown next to it, because a
//!   quiet agent (few Windows events) is not a stopped one.

use std::collections::BTreeMap;

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use serde::Serialize;
use vigil_common::Timestamp;
use vigil_common::heartbeat::{Heartbeat, STALE_SECS};
use vigil_store::AgentRecord;

use crate::state::AppState;
use crate::view::{ApiResult, unavailable};

#[derive(Serialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AgentStatus {
    /// Heartbeat within the last `STALE_SECS`.
    Online,
    /// Heartbeats stopped.
    Offline,
    /// Sends logs but never a heartbeat: an agent older than this feature.
    NoHeartbeat,
}

#[derive(Serialize)]
pub struct AgentView {
    agent_id: String,
    hostname: String,
    status: AgentStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    agent: Option<AgentRecord>,
    /// Newest log from this agent, any dataset.
    #[serde(skip_serializing_if = "Option::is_none")]
    last_log: Option<Timestamp>,
    stale_after_secs: u64,
}

pub async fn heartbeat(State(state): State<AppState>, Json(hb): Json<Heartbeat>) -> Result<StatusCode, (StatusCode, String)> {
    if hb.hostname.trim().is_empty() {
        return Err((StatusCode::BAD_REQUEST, "hostname is empty".into()));
    }
    state.store.record_heartbeat(&hb, Timestamp::now()).await.map_err(unavailable)?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn agents(State(state): State<AppState>) -> ApiResult<Vec<AgentView>> {
    let registry = state.store.agents().await.map_err(unavailable)?;
    let logs = state.store.log_stats().await.map_err(unavailable)?;

    // Newest log per agent, and the host name seen in its logs.
    let mut last_log: BTreeMap<String, (Timestamp, String)> = BTreeMap::new();
    for s in &logs.sources {
        let e = last_log.entry(s.agent_id.clone()).or_insert((s.last_seen, s.hostname.clone()));
        if s.last_seen > e.0 {
            *e = (s.last_seen, s.hostname.clone());
        }
    }

    let now = Timestamp::now();
    let mut out: Vec<AgentView> = registry
        .into_iter()
        .map(|a| {
            let age = now.duration_since(a.last_heartbeat).as_secs();
            AgentView {
                agent_id: a.agent_id.clone(),
                hostname: a.hostname.clone(),
                status: if age <= STALE_SECS as i64 { AgentStatus::Online } else { AgentStatus::Offline },
                last_log: last_log.remove(&a.agent_id).map(|(t, _)| t),
                agent: Some(a),
                stale_after_secs: STALE_SECS,
            }
        })
        .collect();
    out.extend(last_log.into_iter().map(|(id, (t, host))| AgentView {
        agent_id: id,
        hostname: host,
        status: AgentStatus::NoHeartbeat,
        agent: None,
        last_log: Some(t),
        stale_after_secs: STALE_SECS,
    }));
    out.sort_by(|a, b| a.hostname.cmp(&b.hostname));
    Ok(Json(out))
}
