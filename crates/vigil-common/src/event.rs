//! An event groups related alerts into one unit of work (formerly "case").
//! It has an owner, a status, a risk score and a resolution, and is kept in
//! PostgreSQL permanently.

use serde::{Deserialize, Serialize};

use crate::Timestamp;
use crate::entity::EntityRef;
use crate::ids::{AlertId, EventId};
use crate::risk::{RiskBreakdown, RiskScore};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Event {
    pub id: EventId,
    pub title: String,
    pub status: EventStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolution: Option<Resolution>,
    pub risk: RiskBreakdown,
    /// Login name of the analyst, `None` while unassigned.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    pub alert_ids: Vec<AlertId>,
    pub entities: Vec<EntityRef>,
    pub first_seen: Timestamp,
    pub last_seen: Timestamp,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

impl Event {
    pub fn score(&self) -> RiskScore {
        self.risk.score()
    }

    pub fn is_open(&self) -> bool {
        self.status != EventStatus::Closed
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventStatus {
    New,
    Investigating,
    /// A playbook step waits for a human to approve it.
    AwaitingApproval,
    Closed,
}

/// Set when the event is closed. Feeds the false-positive rate per rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Resolution {
    TruePositive,
    FalsePositive,
    /// Real activity, but expected (admin work, approved scan).
    Benign,
    Duplicate,
}

/// One line in the event's history tab. Every change leaves one.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EventActivity {
    pub event_id: EventId,
    pub at: Timestamp,
    /// Analyst login, or `system` for automatic steps.
    pub actor: String,
    pub kind: ActivityKind,
    pub message: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActivityKind {
    Created,
    AlertAdded,
    StatusChanged,
    Assigned,
    Note,
    PlaybookStep,
    AiAnalysis,
    /// A risk factor was added from other data (vulnerabilities, intel).
    Enriched,
    Closed,
}
