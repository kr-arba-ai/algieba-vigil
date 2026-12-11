//! Entities are the shared keys that connect every screen: click a host,
//! IP, user or event number anywhere and the same pivot menu opens.
//! Alerts and events store the entities they involve, so "related events
//! for 203.0.113.45" is a simple index lookup.

use std::fmt;
use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::ids::EventId;
use crate::log::LogRecord;

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum Entity {
    Host(String),
    Ip(IpAddr),
    /// `DOMAIN\name` on Windows, plain name on Linux.
    User(String),
    Event(EventId),
}

/// Why an entity is attached to an alert or event. Shown next to the value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntityRole {
    /// The machine the log came from.
    Host,
    /// Initiator, e.g. the attacker's IP.
    Source,
    /// Target, e.g. the server being scanned.
    Destination,
    /// Account that logged in or ran the process.
    Actor,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct EntityRef {
    pub entity: Entity,
    pub role: EntityRole,
}

impl Entity {
    /// The search filter this entity opens in log search.
    pub fn search_field(&self) -> &'static str {
        match self {
            Self::Host(_) => "host.name",
            Self::Ip(_) => "source.ip",
            Self::User(_) => "user.name",
            Self::Event(_) => "event_id",
        }
    }
}

impl fmt::Display for Entity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Host(h) => f.write_str(h),
            Self::Ip(ip) => ip.fmt(f),
            Self::User(u) => f.write_str(u),
            Self::Event(e) => e.fmt(f),
        }
    }
}

/// Pull the entities out of one log. Detection calls this for every match.
pub fn extract(log: &LogRecord) -> Vec<EntityRef> {
    let mut out = Vec::new();
    if !log.host.name.is_empty() {
        out.push(EntityRef { entity: Entity::Host(log.host.name.clone()), role: EntityRole::Host });
    }
    if let Some(ip) = log.source.as_ref().and_then(|s| s.ip) {
        out.push(EntityRef { entity: Entity::Ip(ip), role: EntityRole::Source });
    }
    if let Some(ip) = log.destination.as_ref().and_then(|d| d.ip) {
        out.push(EntityRef { entity: Entity::Ip(ip), role: EntityRole::Destination });
    }
    if let Some(user) = &log.user {
        let name = match &user.domain {
            Some(d) => format!("{d}\\{}", user.name),
            None => user.name.clone(),
        };
        out.push(EntityRef { entity: Entity::User(name), role: EntityRole::Actor });
    }
    out
}
