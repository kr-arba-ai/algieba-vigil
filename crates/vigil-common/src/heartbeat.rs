//! Agent heartbeat: "I am alive", sent every minute whether or not there are
//! logs. Lets the server tell a stopped agent from a quiet one.

use serde::{Deserialize, Serialize};

use crate::Timestamp;
use crate::ids::AgentId;

/// How often agents send a heartbeat.
pub const INTERVAL_SECS: u64 = 60;

/// An agent is "응답 없음" after missing this many seconds of heartbeats
/// (three intervals, so one lost request does not flip it).
pub const STALE_SECS: u64 = 3 * INTERVAL_SECS;

/// Body of `POST /api/v1/heartbeat`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Heartbeat {
    pub agent_id: AgentId,
    pub hostname: String,
    /// Agent version (`CARGO_PKG_VERSION`).
    pub version: String,
    /// `windows` or `linux`.
    pub os: String,
    /// When this agent process started.
    pub started_at: Timestamp,
    /// Datasets this agent is configured to collect, e.g. `linux.auth`.
    pub datasets: Vec<String>,
    /// Batches waiting in the local spool (server was unreachable).
    pub spool_pending: u64,
    /// `[response] enabled` in agent.toml: this agent polls for and runs
    /// response commands. Older agents omit it (= false).
    #[serde(default)]
    pub response: bool,
}
