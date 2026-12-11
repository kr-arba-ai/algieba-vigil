//! Response commands. SOAR creates them, an analyst approves the risky ones,
//! and the agent on the target host executes them and reports back.

use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::Timestamp;
use crate::ids::{AgentId, CommandId, EventId, PlaybookRunId};

/// How long an approved command waits for its agent. The agent refuses it
/// after `expires_at`, and the server marks it expired.
pub const COMMAND_TTL_SECS: i64 = 10 * 60;

/// How often agents with response turned on ask for commands.
pub const POLL_SECS: u64 = 10;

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

/// Life of one response action on the server, from proposal to result.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionStatus {
    /// A playbook suggested it; waits for an analyst.
    Proposed,
    /// An analyst said no.
    Declined,
    /// Approved, waiting for the agent to pick it up.
    Approved,
    /// The agent picked it up.
    Sent,
    Succeeded,
    Failed,
    /// The agent refused it (local policy, expired, unsupported).
    Rejected,
    /// Approved but no agent picked it up in time.
    Expired,
}

impl ActionStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Proposed => "proposed",
            Self::Declined => "declined",
            Self::Approved => "approved",
            Self::Sent => "sent",
            Self::Succeeded => "succeeded",
            Self::Failed => "failed",
            Self::Rejected => "rejected",
            Self::Expired => "expired",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        [
            Self::Proposed,
            Self::Declined,
            Self::Approved,
            Self::Sent,
            Self::Succeeded,
            Self::Failed,
            Self::Rejected,
            Self::Expired,
        ]
        .into_iter()
        .find(|v| v.as_str() == s)
    }
}

impl From<CommandStatus> for ActionStatus {
    fn from(s: CommandStatus) -> Self {
        match s {
            CommandStatus::Succeeded => Self::Succeeded,
            CommandStatus::Failed => Self::Failed,
            CommandStatus::Rejected => Self::Rejected,
        }
    }
}

/// Body of `POST /api/v1/agent/poll`: results of commands run since the last
/// poll. The reply ([`PollReply`]) carries the commands to run next.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentPoll {
    pub agent_id: AgentId,
    #[serde(default)]
    pub outcomes: Vec<CommandOutcome>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PollReply {
    pub commands: Vec<ResponseCommand>,
}

impl ResponseAction {
    /// The `type` tag, e.g. `block_ip`.
    pub fn kind(&self) -> &'static str {
        match self {
            Self::BlockIp { .. } => "block_ip",
            Self::UnblockIp { .. } => "unblock_ip",
            Self::IsolateHost => "isolate_host",
            Self::ReleaseHost => "release_host",
            Self::KillProcess { .. } => "kill_process",
            Self::DisableUser { .. } => "disable_user",
            Self::QuarantineFile { .. } => "quarantine_file",
        }
    }

    /// What the action is aimed at, as text: an IP, a pid, a user name.
    pub fn target(&self) -> String {
        match self {
            Self::BlockIp { ip, .. } | Self::UnblockIp { ip } => ip.to_string(),
            Self::IsolateHost | Self::ReleaseHost => String::new(),
            Self::KillProcess { pid } => pid.to_string(),
            Self::DisableUser { name } => name.clone(),
            Self::QuarantineFile { path } => path.clone(),
        }
    }

    /// One Korean line for history and screens.
    pub fn describe(&self) -> String {
        match self {
            Self::BlockIp { ip, duration_secs } => format!("{ip} {} 차단", duration_ko(*duration_secs)),
            Self::UnblockIp { ip } => format!("{ip} 차단 해제"),
            Self::IsolateHost => "호스트 격리".into(),
            Self::ReleaseHost => "호스트 격리 해제".into(),
            Self::KillProcess { pid } => format!("프로세스 {pid} 종료"),
            Self::DisableUser { name } => format!("계정 {name} 비활성화"),
            Self::QuarantineFile { path } => format!("파일 {path} 격리"),
        }
    }
}

/// `3600` -> `1시간`, `5400` -> `90분`.
pub fn duration_ko(secs: u64) -> String {
    match secs {
        s if s >= 86_400 && s % 86_400 == 0 => format!("{}일", s / 86_400),
        s if s >= 3_600 && s % 3_600 == 0 => format!("{}시간", s / 3_600),
        s if s >= 60 && s % 60 == 0 => format!("{}분", s / 60),
        s => format!("{s}초"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wire_format_and_labels() {
        let a = ResponseAction::BlockIp { ip: "10.0.0.9".parse().unwrap(), duration_secs: 3600 };
        assert_eq!(serde_json::to_value(&a).unwrap(), serde_json::json!({"type": "block_ip", "ip": "10.0.0.9", "duration_secs": 3600}));
        assert_eq!(a.kind(), "block_ip");
        assert_eq!(a.describe(), "10.0.0.9 1시간 차단");
        assert_eq!(duration_ko(5400), "90분");
        assert_eq!(ActionStatus::parse("sent"), Some(ActionStatus::Sent));
    }
}
