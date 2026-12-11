//! Suricata alerts: each `event_type=alert` record is already a detection,
//! so it becomes an alert directly (`RuleKind::Single`).
//!
//! A scan fires the same signature hundreds of times. Repeats of one
//! signature from one source IP within the window update the existing alert
//! (last seen, log ids) instead of creating new ones. Grouping uses the
//! source IP like the brute-force rules, so an IDS alert and failed logons
//! from the same attacker land in one event.

use std::collections::HashMap;

use vigil_common::Timestamp;
use vigil_common::alert::{Alert, Enrichment, RuleKind, RuleLevel, RuleRef};
use vigil_common::entity;
use vigil_common::ids::{AlertId, RuleId};
use vigil_common::log::{EventKind, LogRecord};
use vigil_common::module::Detector;

use crate::bruteforce::{key_of, merge};
use crate::secs_between;

const MAX_LOG_IDS: usize = 200;

pub struct SuricataAlerts {
    window_secs: i64,
    /// (signature id, group key) -> alert still collecting repeats.
    active: HashMap<(String, String), Alert>,
}

impl Default for SuricataAlerts {
    fn default() -> Self {
        Self::new(300)
    }
}

impl SuricataAlerts {
    pub fn new(window_secs: i64) -> Self {
        Self { window_secs, active: HashMap::new() }
    }
}

impl Detector for SuricataAlerts {
    fn name(&self) -> &str {
        "suricata-alerts"
    }

    fn observe(&mut self, log: &LogRecord) -> Vec<Alert> {
        if log.event.kind != EventKind::Alert || log.event.dataset != "suricata.eve" {
            return Vec::new();
        }
        let sid = log.labels.get("suricata.signature_id").cloned().unwrap_or_default();
        let key = match log.source.as_ref().and_then(|s| s.ip) {
            Some(ip) => key_of(log, ip),
            None => log.host.name.clone(),
        };
        let at = log.timestamp;
        let window = self.window_secs;
        self.active.retain(|_, a| secs_between(a.last_seen, at) <= window);

        if let Some(alert) = self.active.get_mut(&(sid.clone(), key.clone())) {
            alert.last_seen = alert.last_seen.max(at);
            if alert.log_ids.len() < MAX_LOG_IDS {
                alert.log_ids.push(log.id);
            }
            merge(&mut alert.entities, entity::extract(log));
            return vec![alert.clone()];
        }

        let title = log.labels.get("suricata.signature").cloned().unwrap_or_else(|| format!("Suricata SID {sid}"));
        let techniques = log
            .labels
            .get("suricata.mitre_technique_id")
            .map(|t| t.split(',').map(str::to_owned).collect())
            .unwrap_or_default();
        let alert = Alert {
            id: AlertId::new(),
            rule: RuleRef {
                id: RuleId(format!("suricata-{sid}")),
                title,
                level: level(log.labels.get("suricata.severity").map(String::as_str)),
                kind: RuleKind::Single,
                techniques,
            },
            detected_at: Timestamp::now(),
            first_seen: at,
            last_seen: at,
            log_ids: vec![log.id],
            entities: entity::extract(log),
            group_key: key.clone(),
            enrichment: Enrichment::default(),
        };
        self.active.insert((sid, key), alert.clone());
        vec![alert]
    }
}

/// Suricata severity 1 is the most severe.
fn level(severity: Option<&str>) -> RuleLevel {
    match severity {
        Some("1") => RuleLevel::High,
        Some("2") => RuleLevel::Medium,
        Some("3") => RuleLevel::Low,
        _ => RuleLevel::Informational,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vigil_common::ids::{AgentId, LogId};
    use vigil_common::log::{AgentInfo, Endpoint, EventMeta, Host};
    use vigil_common::raw::SourceKind;

    fn ids_alert(sid: &str, src: &str, secs: i64) -> LogRecord {
        let ts = Timestamp::from_second(1_800_000_000 + secs).unwrap();
        let labels = [
            ("suricata.signature_id", sid),
            ("suricata.signature", "ET SCAN test"),
            ("suricata.severity", "1"),
            ("suricata.mitre_technique_id", "T1046"),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .collect();
        LogRecord {
            id: LogId::new(),
            timestamp: ts,
            ingested_at: ts,
            agent: AgentInfo { id: AgentId::new(), source: SourceKind::SuricataEve },
            event: EventMeta { kind: EventKind::Alert, dataset: "suricata.eve".into(), ..Default::default() },
            host: Host { name: "w1".into(), ..Default::default() },
            source: Some(Endpoint { ip: Some(src.parse().unwrap()), port: None, domain: None }),
            destination: None,
            user: None,
            process: None,
            network: None,
            file: None,
            dns: None,
            url: None,
            labels,
        }
    }

    #[test]
    fn repeats_update_one_alert() {
        let mut d = SuricataAlerts::default();
        let a = d.observe(&ids_alert("1", "203.0.113.5", 0)).remove(0);
        assert_eq!(a.rule.level, RuleLevel::High);
        assert_eq!(a.rule.techniques, vec!["T1046"]);
        assert_eq!(a.group_key, "203.0.113.5");
        let b = d.observe(&ids_alert("1", "203.0.113.5", 60)).remove(0);
        assert_eq!(a.id, b.id);
        assert_eq!(b.log_ids.len(), 2);
        // Other signature or other source: new alert. After the window: new alert.
        assert_ne!(d.observe(&ids_alert("2", "203.0.113.5", 61))[0].id, a.id);
        assert_ne!(d.observe(&ids_alert("1", "203.0.113.6", 61))[0].id, a.id);
        assert_ne!(d.observe(&ids_alert("1", "203.0.113.5", 60 + 301))[0].id, a.id);
    }
}
