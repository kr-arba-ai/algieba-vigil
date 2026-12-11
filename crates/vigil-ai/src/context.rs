//! Event context for the model: what happened, as compact JSON.
//!
//! The text holds real values; [`EventContext::sensitive`] lists the
//! identifiers the Prompt module must replace before it is sent.

use serde_json::{Value, json};
use vigil_common::alert::Alert;
use vigil_common::entity::Entity;
use vigil_common::event::Event;
use vigil_common::log::LogRecord;

use crate::redact::{Kind, Pseudonymizer};

/// Logs sent per event, newest first. Enough to see the pattern.
pub const MAX_LOGS: usize = 40;
/// Characters kept from each raw log line.
const MAX_ORIGINAL: usize = 400;

pub struct EventContext {
    pub text: String,
    pub sensitive: Vec<(Kind, String)>,
}

impl EventContext {
    /// A pseudonymizer that already knows every listed identifier.
    pub fn pseudonymizer(&self) -> Pseudonymizer {
        let mut p = Pseudonymizer::new();
        for (kind, value) in &self.sensitive {
            p.add(*kind, value);
        }
        p
    }
}

pub fn build(event: &Event, alerts: &[Alert], logs: &[LogRecord]) -> EventContext {
    let mut sensitive = Vec::new();
    for e in &event.entities {
        match &e.entity {
            Entity::Ip(ip) => sensitive.push((Kind::Ip, ip.to_string())),
            Entity::User(u) => sensitive.push((Kind::User, u.clone())),
            Entity::Host(h) => sensitive.push((Kind::Host, h.clone())),
            Entity::Event(_) => {}
        }
    }

    let score = event.score();
    let doc = json!({
        "event": {
            "id": event.id.to_string(),
            "title": event.title,
            "status": event.status,
            "risk_score": score.value(),
            "first_seen": event.first_seen.to_string(),
            "last_seen": event.last_seen.to_string(),
            "entities": event.entities.iter().map(|e| json!({"role": e.role, "value": e.entity.to_string()})).collect::<Vec<_>>(),
        },
        "alerts": alerts.iter().map(|a| json!({
            "rule_id": a.rule.id.0,
            "title": a.rule.title,
            "level": a.rule.level,
            "kind": a.rule.kind,
            "techniques": a.rule.techniques,
            "first_seen": a.first_seen.to_string(),
            "last_seen": a.last_seen.to_string(),
            "log_count": a.log_ids.len(),
        })).collect::<Vec<_>>(),
        "sample_logs": logs.iter().take(MAX_LOGS).map(|l| log_json(l, &mut sensitive)).collect::<Vec<_>>(),
    });
    EventContext { text: serde_json::to_string_pretty(&doc).unwrap_or_default(), sensitive }
}

fn log_json(l: &LogRecord, sensitive: &mut Vec<(Kind, String)>) -> Value {
    sensitive.push((Kind::Host, l.host.name.clone()));
    if let Some(u) = &l.user {
        sensitive.push((Kind::User, u.name.clone()));
        if let Some(d) = &u.domain {
            sensitive.push((Kind::Host, d.clone()));
        }
    }
    for ep in [&l.source, &l.destination].into_iter().flatten() {
        if let Some(d) = &ep.domain {
            // Windows puts the client's workstation name here.
            sensitive.push((Kind::Host, d.clone()));
        }
    }
    let ep = |e: &Option<vigil_common::log::Endpoint>| {
        e.as_ref().map(|e| json!({"ip": e.ip.map(|i| i.to_string()), "port": e.port}))
    };
    let original = l.event.original.as_deref().map(|o| o.chars().take(MAX_ORIGINAL).collect::<String>());
    json!({
        "time": l.timestamp.to_string(),
        "dataset": l.event.dataset,
        "action": l.event.action,
        "outcome": l.event.outcome,
        "code": l.event.code,
        "host": l.host.name,
        "user": l.user.as_ref().map(|u| &u.name),
        "source": ep(&l.source),
        "destination": ep(&l.destination),
        "labels": l.labels,
        "original": original,
    })
}
