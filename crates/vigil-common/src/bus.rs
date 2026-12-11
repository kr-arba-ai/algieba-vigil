//! Internal bus topics. Inside the server these are tokio channels; the
//! [`Publisher`] trait hides that so the bus can move to NATS later.
//!
//! Flow: `logs.raw` -> `logs.normalized` -> `alerts.new` -> `alerts.enriched`
//! -> `ai.verdict` / `soar.command`. A module subscribes only to the topics
//! it needs, so turning a module off leaves the rest running.

use serde::{Deserialize, Serialize};

use crate::Result;
use crate::alert::Alert;
use crate::command::ResponseCommand;
use crate::ids::EventId;
use crate::log::LogRecord;
use crate::module::AnalysisResult;
use crate::raw::RawLog;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Topic {
    LogsRaw,
    LogsNormalized,
    AlertsNew,
    AlertsEnriched,
    AiVerdict,
    SoarCommand,
}

impl Topic {
    pub const ALL: [Topic; 6] = [
        Topic::LogsRaw,
        Topic::LogsNormalized,
        Topic::AlertsNew,
        Topic::AlertsEnriched,
        Topic::AiVerdict,
        Topic::SoarCommand,
    ];

    /// Stable name, used in logs, metrics and a future NATS subject.
    pub fn name(self) -> &'static str {
        match self {
            Topic::LogsRaw => "logs.raw",
            Topic::LogsNormalized => "logs.normalized",
            Topic::AlertsNew => "alerts.new",
            Topic::AlertsEnriched => "alerts.enriched",
            Topic::AiVerdict => "ai.verdict",
            Topic::SoarCommand => "soar.command",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum BusMessage {
    RawBatch(Vec<RawLog>),
    Normalized(Vec<LogRecord>),
    AlertNew(Box<Alert>),
    AlertEnriched(Box<Alert>),
    AiVerdict { event_id: EventId, result: Box<AnalysisResult> },
    SoarCommand(Box<ResponseCommand>),
}

impl BusMessage {
    pub fn topic(&self) -> Topic {
        match self {
            BusMessage::RawBatch(_) => Topic::LogsRaw,
            BusMessage::Normalized(_) => Topic::LogsNormalized,
            BusMessage::AlertNew(_) => Topic::AlertsNew,
            BusMessage::AlertEnriched(_) => Topic::AlertsEnriched,
            BusMessage::AiVerdict { .. } => Topic::AiVerdict,
            BusMessage::SoarCommand(_) => Topic::SoarCommand,
        }
    }
}

/// Sends a message to its topic. Subscribing is runtime specific and lives
/// in vigil-server.
pub trait Publisher: Send + Sync {
    fn publish(&self, msg: BusMessage) -> Result<()>;
}
