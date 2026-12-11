//! Alert to event grouping. Alerts with the same `group_key` whose time is
//! within `window_secs` of the event's last activity join that event;
//! otherwise a new event (`EVT-0001`, ...) is opened.
//!
//! Risk here uses two factors only: rule severity (highest alert level) and
//! attack stage (a sequence alert means the attack got further than an
//! attempt). Threat intel, asset and vulnerability factors come later.

use std::collections::HashMap;

use vigil_common::Timestamp;
use vigil_common::alert::{Alert, RuleKind, RuleLevel};
use vigil_common::event::{Event, EventStatus};
use vigil_common::ids::{AlertId, EventId};
use vigil_common::risk::RiskBreakdown;

use crate::secs_between;
use crate::ssh::merge;

pub struct EventGrouper {
    window_secs: i64,
    next_id: u64,
    events: Vec<Event>,
    /// group_key -> index of the newest event for that key.
    by_key: HashMap<String, usize>,
    /// Alerts already placed, so updated alerts stay in their event.
    by_alert: HashMap<AlertId, usize>,
}

impl EventGrouper {
    pub fn new(window_secs: u64) -> Self {
        Self {
            window_secs: window_secs as i64,
            next_id: 1,
            events: Vec::new(),
            by_key: HashMap::new(),
            by_alert: HashMap::new(),
        }
    }

    /// Places a new or updated alert and returns its event id.
    pub fn add(&mut self, alert: &Alert) -> EventId {
        let now = Timestamp::now();
        let idx = self.by_alert.get(&alert.id).copied().or_else(|| {
            let i = *self.by_key.get(&alert.group_key)?;
            let ev = &self.events[i];
            (ev.is_open() && secs_between(ev.last_seen, alert.first_seen) <= self.window_secs).then_some(i)
        });
        let idx = match idx {
            Some(i) => i,
            None => {
                let id = EventId(self.next_id);
                self.next_id += 1;
                self.events.push(Event {
                    id,
                    title: format!("{} from {}", alert.rule.title, alert.group_key),
                    status: EventStatus::New,
                    resolution: None,
                    risk: RiskBreakdown::default(),
                    owner: None,
                    alert_ids: Vec::new(),
                    entities: Vec::new(),
                    first_seen: alert.first_seen,
                    last_seen: alert.last_seen,
                    created_at: now,
                    updated_at: now,
                });
                let i = self.events.len() - 1;
                self.by_key.insert(alert.group_key.clone(), i);
                i
            }
        };
        self.by_alert.insert(alert.id, idx);

        let ev = &mut self.events[idx];
        if !ev.alert_ids.contains(&alert.id) {
            ev.alert_ids.push(alert.id);
        }
        merge(&mut ev.entities, alert.entities.clone());
        ev.first_seen = ev.first_seen.min(alert.first_seen);
        ev.last_seen = ev.last_seen.max(alert.last_seen);
        ev.updated_at = now;
        ev.risk.rule_severity = ev.risk.rule_severity.max(severity_points(alert.rule.level));
        ev.risk.attack_stage = ev.risk.attack_stage.max(stage_points(alert.rule.kind));
        ev.id
    }

    pub fn events(&self) -> &[Event] {
        &self.events
    }

    pub fn get(&self, id: EventId) -> Option<&Event> {
        self.events.iter().find(|e| e.id == id)
    }
}

/// Out of [`vigil_common::risk::caps::RULE_SEVERITY`] (40).
fn severity_points(level: RuleLevel) -> u8 {
    match level {
        RuleLevel::Informational => 0,
        RuleLevel::Low => 10,
        RuleLevel::Medium => 20,
        RuleLevel::High => 30,
        RuleLevel::Critical => 40,
    }
}

/// Out of [`vigil_common::risk::caps::ATTACK_STAGE`] (20): an attempt is 10,
/// a sequence (attempt followed by success) is 20.
fn stage_points(kind: RuleKind) -> u8 {
    match kind {
        RuleKind::Sequence => 20,
        _ => 10,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vigil_common::alert::{Enrichment, RuleRef};
    use vigil_common::ids::RuleId;

    fn alert(key: &str, level: RuleLevel, kind: RuleKind, secs: i64) -> Alert {
        let ts = Timestamp::from_second(1_800_000_000 + secs).unwrap();
        Alert {
            id: AlertId::new(),
            rule: RuleRef { id: RuleId("r".into()), title: "R".into(), level, kind, techniques: vec![] },
            detected_at: ts,
            first_seen: ts,
            last_seen: ts,
            log_ids: vec![],
            entities: vec![],
            group_key: key.into(),
            enrichment: Enrichment::default(),
        }
    }

    #[test]
    fn groups_by_key_and_window() {
        let mut g = EventGrouper::new(1800);
        let a = g.add(&alert("1.2.3.4", RuleLevel::High, RuleKind::Threshold, 0));
        let b = g.add(&alert("1.2.3.4", RuleLevel::Critical, RuleKind::Sequence, 60));
        let c = g.add(&alert("1.2.3.4", RuleLevel::High, RuleKind::Threshold, 60 + 1801));
        let d = g.add(&alert("5.6.7.8", RuleLevel::High, RuleKind::Threshold, 0));
        assert_eq!(a, b);
        assert_ne!(a, c);
        assert_ne!(a, d);
        let ev = g.get(a).unwrap();
        assert_eq!(ev.alert_ids.len(), 2);
        assert_eq!(ev.score().value(), 60);
        assert_eq!(a.to_string(), "EVT-0001");
    }
}
