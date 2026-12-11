//! An alert is one rule match. Alerts are never edited by analysts; they are
//! grouped into an [`crate::event::Event`], which is what people work on.

use serde::{Deserialize, Serialize};

use crate::Timestamp;
use crate::entity::EntityRef;
use crate::ids::{AlertId, LogId, RuleId};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Alert {
    pub id: AlertId,
    pub rule: RuleRef,
    pub detected_at: Timestamp,
    /// Time of the first and last matching log (a threshold rule spans minutes).
    pub first_seen: Timestamp,
    pub last_seen: Timestamp,
    /// Logs that made the rule fire. Capped; the full set is a ClickHouse query.
    pub log_ids: Vec<LogId>,
    pub entities: Vec<EntityRef>,
    /// Key that decides grouping, e.g. `rule_id + host.name`. Same key within
    /// the grouping window means same event.
    pub group_key: String,
    /// Filled by vigil-vuln and threat intel on `alerts.enriched`.
    #[serde(default)]
    pub enrichment: Enrichment,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleRef {
    pub id: RuleId,
    pub title: String,
    pub level: RuleLevel,
    pub kind: RuleKind,
    /// ATT&CK technique ids from Sigma tags, e.g. `T1110.001`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub techniques: Vec<String>,
}

/// Sigma `level`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleLevel {
    Informational,
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleKind {
    /// One log matches a Sigma detection.
    Single,
    /// N matches of a key within a window ("20 failed logins in 5 minutes").
    Threshold,
    /// Rules fire in order for the same key ("scan, then successful login").
    Sequence,
    /// Created by an AI monitoring job (scheduled focused monitoring).
    AiSchedule,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Enrichment {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cves: Vec<CveRef>,
    /// Threat intel hits, e.g. "known scanner".
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub intel: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CveRef {
    pub id: String,
    pub cvss: Option<f32>,
    pub epss: Option<f32>,
    /// Listed in CISA Known Exploited Vulnerabilities.
    pub kev: bool,
}
