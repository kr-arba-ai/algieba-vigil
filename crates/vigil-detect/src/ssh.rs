//! SSH brute force: a threshold rule on failed logons per source IP, and a
//! sequence follow-up when a logon from the same IP succeeds afterwards.
//!
//! sshd often writes two failure lines for one connection ("Invalid user X
//! from IP port N" and then "Connection closed by invalid user X IP port N").
//! Failures are therefore counted per connection, keyed by source port.

use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;

use vigil_common::Timestamp;
use vigil_common::alert::{Alert, Enrichment, RuleKind, RuleLevel, RuleRef};
use vigil_common::entity::{self, EntityRef};
use vigil_common::ids::{AlertId, LogId, RuleId};
use vigil_common::log::LogRecord;
use vigil_common::module::Detector;

use crate::secs_between;

pub const RULE_BRUTE_FORCE: &str = "vigil-ssh-brute-force";
pub const RULE_THEN_SUCCESS: &str = "vigil-ssh-brute-force-success";

/// Alerts keep at most this many log ids; the rest is a log search away.
const MAX_LOG_IDS: usize = 200;

pub struct SshBruteForce {
    /// Distinct failed connections needed to fire.
    threshold: usize,
    window_secs: i64,
    per_ip: HashMap<IpAddr, IpState>,
}

#[derive(Default)]
struct IpState {
    /// Failures inside the window, oldest first.
    failures: VecDeque<Failure>,
    /// The brute-force alert currently suppressing duplicates for this IP.
    active: Option<Alert>,
    /// A "then success" alert was already raised for `active`.
    success_alerted: bool,
}

struct Failure {
    at: Timestamp,
    port: Option<u16>,
    log_id: LogId,
    entities: Vec<EntityRef>,
}

impl Default for SshBruteForce {
    /// 5 failed connections from one IP within 5 minutes.
    fn default() -> Self {
        Self::new(5, 300)
    }
}

impl SshBruteForce {
    pub fn new(threshold: usize, window_secs: i64) -> Self {
        Self { threshold, window_secs, per_ip: HashMap::new() }
    }

    fn on_failure(&mut self, log: &LogRecord, ip: IpAddr) -> Option<Alert> {
        let (threshold, window) = (self.threshold, self.window_secs);
        let st = self.per_ip.entry(ip).or_default();
        let at = log.timestamp;
        while st.failures.front().is_some_and(|f| secs_between(f.at, at) > window) {
            st.failures.pop_front();
        }
        st.failures.push_back(Failure {
            at,
            port: log.source.as_ref().and_then(|s| s.port),
            log_id: log.id,
            entities: entity::extract(log),
        });

        // Still inside the active alert's window: extend it, no new alert.
        if let Some(alert) = st.active.as_mut() {
            if secs_between(alert.last_seen, at) <= window {
                alert.last_seen = alert.last_seen.max(at);
                if alert.log_ids.len() < MAX_LOG_IDS {
                    alert.log_ids.push(log.id);
                }
                merge(&mut alert.entities, entity::extract(log));
                return Some(alert.clone());
            }
            st.active = None;
            st.success_alerted = false;
        }

        if distinct_connections(&st.failures) < threshold {
            return None;
        }
        let mut entities = Vec::new();
        for f in &st.failures {
            merge(&mut entities, f.entities.clone());
        }
        let alert = Alert {
            id: AlertId::new(),
            rule: RuleRef {
                id: RuleId(RULE_BRUTE_FORCE.into()),
                title: "SSH brute force".into(),
                level: RuleLevel::High,
                kind: RuleKind::Threshold,
                techniques: vec!["T1110".into()],
            },
            detected_at: Timestamp::now(),
            first_seen: st.failures.front().map_or(at, |f| f.at),
            last_seen: at,
            log_ids: st.failures.iter().map(|f| f.log_id).take(MAX_LOG_IDS).collect(),
            entities,
            group_key: ip.to_string(),
            enrichment: Enrichment::default(),
        };
        st.active = Some(alert.clone());
        Some(alert)
    }

    fn on_success(&mut self, log: &LogRecord, ip: IpAddr) -> Option<Alert> {
        let window = self.window_secs;
        let st = self.per_ip.get_mut(&ip)?;
        let active = st.active.as_ref()?;
        if st.success_alerted || secs_between(active.last_seen, log.timestamp) > window {
            return None;
        }
        st.success_alerted = true;
        let mut entities = active.entities.clone();
        merge(&mut entities, entity::extract(log));
        Some(Alert {
            id: AlertId::new(),
            rule: RuleRef {
                id: RuleId(RULE_THEN_SUCCESS.into()),
                title: "SSH brute force then success".into(),
                level: RuleLevel::Critical,
                kind: RuleKind::Sequence,
                techniques: vec!["T1110".into(), "T1078".into()],
            },
            detected_at: Timestamp::now(),
            first_seen: active.first_seen,
            last_seen: log.timestamp,
            log_ids: vec![log.id],
            entities,
            group_key: ip.to_string(),
            enrichment: Enrichment::default(),
        })
    }
}

impl Detector for SshBruteForce {
    fn name(&self) -> &str {
        "ssh-brute-force"
    }

    fn observe(&mut self, log: &LogRecord) -> Vec<Alert> {
        if !log.event.category.iter().any(|c| c == "authentication") {
            return Vec::new();
        }
        let Some(ip) = log.source.as_ref().and_then(|s| s.ip) else {
            return Vec::new();
        };
        let alert = match log.event.action.as_deref() {
            Some("logon-failed") => self.on_failure(log, ip),
            Some("logon-success") => self.on_success(log, ip),
            _ => None,
        };
        alert.into_iter().collect()
    }
}

/// Failures without a port each count as their own connection.
fn distinct_connections(failures: &VecDeque<Failure>) -> usize {
    let mut ports: Vec<u16> = failures.iter().filter_map(|f| f.port).collect();
    ports.sort_unstable();
    ports.dedup();
    ports.len() + failures.iter().filter(|f| f.port.is_none()).count()
}

pub(crate) fn merge(into: &mut Vec<EntityRef>, more: Vec<EntityRef>) {
    for e in more {
        if !into.contains(&e) {
            into.push(e);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vigil_common::ids::AgentId;
    use vigil_common::log::{AgentInfo, Endpoint, EventMeta, Host, Outcome, User};
    use vigil_common::raw::SourceKind;

    fn auth(action: &str, ip: &str, port: u16, secs: i64) -> LogRecord {
        let ts = Timestamp::from_second(1_800_000_000 + secs).unwrap();
        LogRecord {
            id: LogId::new(),
            timestamp: ts,
            ingested_at: ts,
            agent: AgentInfo { id: AgentId::new(), source: SourceKind::LinuxAuthLog },
            event: EventMeta {
                category: vec!["authentication".into()],
                action: Some(action.into()),
                outcome: Some(if action == "logon-success" { Outcome::Success } else { Outcome::Failure }),
                dataset: "linux.auth".into(),
                ..Default::default()
            },
            host: Host { name: "h1".into(), ..Default::default() },
            source: Some(Endpoint { ip: Some(ip.parse().unwrap()), port: Some(port), domain: None }),
            destination: None,
            user: Some(User { name: "bob".into(), domain: None }),
            process: None,
            network: None,
            file: None,
            dns: None,
            url: None,
            labels: Default::default(),
        }
    }

    #[test]
    fn fires_once_at_threshold_then_updates() {
        let mut d = SshBruteForce::default();
        let mut ids = Vec::new();
        for i in 0..8 {
            // Two lines per connection: only the port makes it distinct.
            for a in d.observe(&auth("logon-failed", "10.0.0.9", 40000 + i, i as i64 * 10)) {
                ids.push(a.id);
            }
            d.observe(&auth("logon-failed", "10.0.0.9", 40000 + i, i as i64 * 10));
        }
        assert!(!ids.is_empty());
        assert!(ids.iter().all(|id| *id == ids[0]), "one alert, updated in place");
        assert!(d.observe(&auth("logon-failed", "10.0.0.8", 1, 0)).is_empty());
    }

    #[test]
    fn four_connections_do_not_fire() {
        let mut d = SshBruteForce::default();
        for i in 0..4 {
            for _ in 0..3 {
                assert!(d.observe(&auth("logon-failed", "10.0.0.9", 50000 + i, 0)).is_empty());
            }
        }
    }

    #[test]
    fn success_after_brute_force_is_critical_once() {
        let mut d = SshBruteForce::default();
        for i in 0..5 {
            d.observe(&auth("logon-failed", "10.0.0.9", 40000 + i, i as i64));
        }
        let a = d.observe(&auth("logon-success", "10.0.0.9", 41000, 30));
        assert_eq!(a.len(), 1);
        assert_eq!(a[0].rule.level, RuleLevel::Critical);
        assert!(d.observe(&auth("logon-success", "10.0.0.9", 41001, 31)).is_empty());
        // Success from an unrelated IP is ignored.
        assert!(d.observe(&auth("logon-success", "10.0.0.7", 1, 31)).is_empty());
    }
}
