//! What an agent sends before parsing. The server keeps `payload` as
//! `event.original` so analysts can always see the untouched line.

use serde::{Deserialize, Serialize};

use crate::Timestamp;
use crate::ids::AgentId;

/// Where a raw log came from. Each variant has one parser in the server.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceKind {
    /// Windows Event Log (Security, Sysmon), rendered as XML by EvtRender.
    WindowsEventLog,
    /// journald entry from `journalctl -o json`.
    Journald,
    /// Plain text line from /var/log/auth.log or /var/log/secure.
    LinuxAuthLog,
    /// One JSON line from Suricata eve.json.
    SuricataEve,
    /// RFC 5424 / 3164 syslog from an agentless device (firewall, switch).
    Syslog,
}

impl SourceKind {
    /// Value stored in `event.dataset`.
    pub fn dataset(self) -> &'static str {
        match self {
            Self::WindowsEventLog => "windows.eventlog",
            Self::Journald => "linux.journald",
            Self::LinuxAuthLog => "linux.auth",
            Self::SuricataEve => "suricata.eve",
            Self::Syslog => "syslog",
        }
    }
}

/// One raw line. Agents batch these as gzip NDJSON (`POST /api/v1/ingest`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RawLog {
    pub agent_id: AgentId,
    pub source: SourceKind,
    /// When the agent read it. The log's own time is parsed later.
    pub collected_at: Timestamp,
    /// Host name as the agent sees itself.
    pub hostname: String,
    pub payload: String,
}
