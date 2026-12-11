//! Response commands. SOAR creates them, an analyst approves the risky ones,
//! and the agent on the target host executes them and reports back.

use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::Timestamp;
use crate::ids::{AgentId, CommandId, EventId, PlaybookRunId};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResponseCommand {
    pub id: CommandId,
    pub agent_id: AgentId,
    pub action: ResponseAction,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event_id: Option<EventId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub playbook_run: Option<PlaybookRunId>,
    pub requested_at: Timestamp,
    /// Analyst who approved it. `None` for actions a playbook may run alone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approved_by: Option<String>,
    /// The agent refuses commands it picks up after this time.
    pub expires_at: Timestamp,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ResponseAction {
    BlockIp { ip: IpAddr, duration_secs: u64 },
    UnblockIp { ip: IpAddr },
    /// Cut all network traffic except to the Vigil server.
    IsolateHost,
    ReleaseHost,
    KillProcess { pid: u32 },
    DisableUser { name: String },
    QuarantineFile { path: String },
}

impl ResponseAction {
    /// Actions that change access for people or machines need a human yes.
    pub fn needs_approval(&self) -> bool {
        !matches!(self, Self::UnblockIp { .. } | Self::ReleaseHost)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommandOutcome {
    pub command_id: CommandId,
    pub finished_at: Timestamp,
    pub status: CommandStatus,
    /// Agent's own words: the firewall rule it added, the error it hit.
    pub detail: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CommandStatus {
    Succeeded,
    Failed,
    /// Expired, unsupported on this OS, or refused by local policy.
    Rejected,
}
