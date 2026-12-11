//! Alert to event grouping. Alerts with the same `group_key` whose time is
//! within `window_secs` of the event's last activity join that event;
//! otherwise a new event (`EVT-0001`, ...) is opened. Only events that can
//! still grow are kept in memory; the store has the rest.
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
use crate::bruteforce::merge;

pub struct EventGrouper {
    window_secs: i64,
    next_id: u64,
    /// Events that can still receive alerts. Older ones are pruned; the
    /// store keeps them.
    events: HashMap<EventId, Tracked>,
    /// group_key -> newest event for that key.
    by_key: HashMap<String, EventId>,
    /// Alerts already placed, so updated alerts stay in their event.
    by_alert: HashMap<AlertId, EventId>,
}

struct Tracked {
    event: Event,
    group_key: String,
}

impl EventGrouper {
    pub fn new(window_secs: u64) -> Self {
        Self {
            window_secs: window_secs as i64,
            next_id: 1,
            events: HashMap::new(),
            by_key: HashMap::new(),
            by_alert: HashMap::new(),
        }
    }

    /// Rebuilds state after a restart from events loaded from the store:
    /// `(event, group_key)` for recent open events, and the highest event
    /// number ever used so numbering continues.
    pub fn restore(&mut self, recent: Vec<(Event, String)>, max_id: u64) {
        self.next_id = self.next_id.max(max_id + 1);
        for (event, group_key) in recent {
            let id = event.id;
            for a in &event.alert_ids {
                self.by_alert.insert(*a, id);
            }
            let newer = self
                .by_key
                .get(&group_key)
                .and_then(|k| self.events.get(k))
                .is_none_or(|t| t.event.last_seen <= event.last_seen);
            if newer {
                self.by_key.insert(group_key.clone(), id);
            }
            self.events.insert(id, Tracked { event, group_key });
        }
    }

    /// Places a new or updated alert and returns the event as it is now.
    pub fn add(&mut self, alert: &Alert) -> &Event {
        let now = Timestamp::now();
        let existing = self.by_alert.get(&alert.id).copied().filter(|id| self.events.contains_key(id)).or_else(|| {
            let id = *self.by_key.get(&alert.group_key)?;
            let ev = &self.events.get(&id)?.event;
            (ev.is_open() && secs_between(ev.last_seen, alert.first_seen) <= self.window_secs).then_some(id)
        });
        let id = match existing {
            Some(id) => id,
            None => {
                let id = EventId(self.next_id);
                self.next_id += 1;
                let event = Event {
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
                };
                self.events.insert(id, Tracked { event, group_key: alert.group_key.clone() });
                self.by_key.insert(alert.group_key.clone(), id);
                id
            }
        };
        self.by_alert.insert(alert.id, id);

        let ev = &mut self.events.get_mut(&id).expect("event just placed").event;
        if !ev.alert_ids.contains(&alert.id) {
            ev.alert_ids.push(alert.id);
        }
        merge(&mut ev.entities, alert.entities.clone());
        ev.first_seen = ev.first_seen.min(alert.first_seen);
        ev.last_seen = ev.last_seen.max(alert.last_seen);
        ev.updated_at = now;
        ev.risk.rule_severity = ev.risk.rule_severity.max(severity_points(alert.rule.level));
        ev.risk.attack_stage = ev.risk.attack_stage.max(stage_points(alert.rule.kind));
        ev
    }

    /// The event an alert was already placed in, if it is still tracked.
    pub fn placed(&self, alert: AlertId) -> Option<EventId> {
        self.by_alert.get(&alert).copied().filter(|id| self.events.contains_key(id))
    }

    /// Applies an analyst's change (status, owner, resolution) to the
    /// tracked copy, so later alerts build on it. Returns the tracked copy
    /// with the change applied, or `None` if the event is no longer tracked.
    pub fn update(&mut self, id: EventId, f: impl FnOnce(&mut Event)) -> Option<Event> {
        let t = self.events.get_mut(&id)?;
        f(&mut t.event);
        Some(t.event.clone())
    }

    /// The `group_key` an event was opened for (stored with the event).
    pub fn group_key(&self, id: EventId) -> Option<&str> {
        self.events.get(&id).map(|t| t.group_key.as_str())
    }

    /// Forgets events whose last activity is older than the window, so
    /// memory stays bounded. They can no longer receive new alerts.
    pub fn prune(&mut self, now: Timestamp) {
        let window = self.window_secs;
        self.events.retain(|_, t| secs_between(t.event.last_seen, now) <= window);
        let events = &self.events;
        self.by_key.retain(|_, id| events.contains_key(id));
        self.by_alert.retain(|_, id| events.contains_key(id));
    }

    pub fn get(&self, id: EventId) -> Option<&Event> {
        self.events.get(&id).map(|t| &t.event)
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
        let a = g.add(&alert("1.2.3.4", RuleLevel::High, RuleKind::Threshold, 0)).id;
        let b = g.add(&alert("1.2.3.4", RuleLevel::Critical, RuleKind::Sequence, 60)).id;
        let c = g.add(&alert("1.2.3.4", RuleLevel::High, RuleKind::Threshold, 60 + 1801)).id;
        let d = g.add(&alert("5.6.7.8", RuleLevel::High, RuleKind::Threshold, 0)).id;
        assert_eq!(a, b);
        assert_ne!(a, c);
        assert_ne!(a, d);
        let ev = g.get(a).unwrap();
        assert_eq!(ev.alert_ids.len(), 2);
        assert_eq!(ev.score().value(), 60);
        assert_eq!(a.to_string(), "EVT-0001");
        assert_eq!(g.group_key(a), Some("1.2.3.4"));
    }

    #[test]
    fn closed_event_takes_no_new_alerts() {
        let mut g = EventGrouper::new(1800);
        let a = g.add(&alert("1.2.3.4", RuleLevel::High, RuleKind::Threshold, 0)).id;
        g.update(a, |e| e.status = EventStatus::Closed).unwrap();
        let b = g.add(&alert("1.2.3.4", RuleLevel::High, RuleKind::Threshold, 60)).id;
        assert_ne!(a, b);
        assert_eq!(g.get(a).unwrap().status, EventStatus::Closed);
    }

    #[test]
    fn restore_continues_numbering_and_joins_open_event() {
        let mut g = EventGrouper::new(1800);
        let first = alert("1.2.3.4", RuleLevel::High, RuleKind::Threshold, 0);
        let ev = g.add(&first).clone();
        let mut g2 = EventGrouper::new(1800);
        g2.restore(vec![(ev.clone(), "1.2.3.4".into())], 7);
        assert_eq!(g2.add(&alert("1.2.3.4", RuleLevel::High, RuleKind::Threshold, 30)).id, ev.id);
        assert_eq!(g2.add(&alert("9.9.9.9", RuleLevel::High, RuleKind::Threshold, 30)).id, EventId(8));
    }
}
