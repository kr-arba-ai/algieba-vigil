//! Runs every enabled Sigma rule on each log. A rule that keeps matching
//! for the same source IP (or host) within the window updates one alert
//! instead of raising a new one, like Suricata repeats.

use std::collections::HashMap;

use rsigma_eval::event::JsonEvent;
use vigil_common::Timestamp;
use vigil_common::alert::{Alert, Enrichment, RuleRef};
use vigil_common::entity;
use vigil_common::ids::{AlertId, RuleId};
use vigil_common::log::LogRecord;
use vigil_common::module::Detector;

use crate::bruteforce::{key_of, merge};
use crate::catalog::Rules;
use crate::secs_between;
use crate::sigma::{EventSource, fields};

const MAX_LOG_IDS: usize = 200;

pub struct SigmaDetector {
    rules: Rules,
    window_secs: i64,
    /// (rule id, group key) -> alert still collecting repeats.
    active: HashMap<(String, String), Alert>,
}

impl SigmaDetector {
    pub fn new(rules: Rules) -> Self {
        Self { rules, window_secs: 300, active: HashMap::new() }
    }
}

impl Detector for SigmaDetector {
    fn name(&self) -> &str {
        "sigma"
    }

    fn observe(&mut self, log: &LogRecord) -> Vec<Alert> {
        let set = self.rules.current();
        let src = EventSource::of(log);
        let candidates: Vec<_> =
            set.rules.iter().filter(|r| r.accepts(&src) && self.rules.switch.is_enabled(&r.info.id)).collect();
        if candidates.is_empty() {
            return Vec::new();
        }
        let doc = fields(log);
        let event = JsonEvent::borrow(&doc);
        let at = log.timestamp;
        let window = self.window_secs;
        self.active.retain(|_, a| secs_between(a.last_seen, at) <= window);
        let key = match log.source.as_ref().and_then(|s| s.ip) {
            Some(ip) => key_of(log, ip),
            None => log.host.name.clone(),
        };

        let mut out = Vec::new();
        for rule in candidates {
            if !rule.matches(&src, &event) {
                continue;
            }
            let slot = (rule.info.id.clone(), key.clone());
            if let Some(alert) = self.active.get_mut(&slot) {
                alert.last_seen = alert.last_seen.max(at);
                if alert.log_ids.len() < MAX_LOG_IDS {
                    alert.log_ids.push(log.id);
                }
                merge(&mut alert.entities, entity::extract(log));
                out.push(alert.clone());
                continue;
            }
            let alert = Alert {
                id: AlertId::new(),
                rule: RuleRef {
                    id: RuleId(rule.info.id.clone()),
                    title: rule.info.title.clone(),
                    level: rule.info.level,
                    kind: rule.info.kind,
                    techniques: rule.info.techniques.clone(),
                },
                detected_at: Timestamp::now(),
                first_seen: at,
                last_seen: at,
                log_ids: vec![log.id],
                entities: entity::extract(log),
                group_key: key.clone(),
                enrichment: Enrichment::default(),
            };
            self.active.insert(slot, alert.clone());
            out.push(alert);
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_log;
    use vigil_common::log::{Process, User};

    fn rules_dir(yaml: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("vigil-sigma-{}", AlertId::new()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("r.yml"), yaml).unwrap();
        dir
    }

    fn sudo(cmd: &str, user: &str, secs: i64) -> LogRecord {
        let mut log = test_log("linux.auth");
        log.timestamp = Timestamp::from_second(1_800_000_000 + secs).unwrap();
        log.event.action = Some("sudo-command".into());
        log.process = Some(Process { pid: None, name: Some("sudo".into()), executable: None, command_line: None, parent: None });
        log.labels.insert("process.command_line".into(), cmd.into());
        log.user = Some(User { name: user.into(), domain: None });
        log
    }

    const RULE: &str = "title: Sudo shell\nid: t-sudo-shell\nlevel: high\nlogsource: {product: linux, service: auth}\n\
        detection:\n  sudo: {event.action: sudo-command}\n  shell:\n    process.command_line|endswith: ['/bin/bash', '/bin/sh']\n\
        \x20 admin: {user.name: ansible}\n  condition: sudo and shell and not admin\n";

    #[test]
    fn matches_dedups_and_switches() {
        let dir = rules_dir(RULE);
        let rules = Rules::load(&dir);
        assert!(rules.current().errors.is_empty(), "{:?}", rules.current().errors);
        let mut d = SigmaDetector::new(rules.clone());
        let a = d.observe(&sudo("/bin/bash", "scanner", 0));
        assert_eq!(a.len(), 1);
        assert_eq!(a[0].rule.id.0, "t-sudo-shell");
        assert!(d.observe(&sudo("/bin/bash", "ansible", 1)).is_empty());
        assert!(d.observe(&sudo("/usr/bin/apt update", "scanner", 2)).is_empty());
        let b = d.observe(&sudo("/bin/sh", "scanner", 60));
        assert_eq!(b[0].id, a[0].id, "repeat within window updates the alert");
        assert_eq!(b[0].log_ids.len(), 2);
        rules.switch.set("t-sudo-shell", false);
        assert!(d.observe(&sudo("/bin/bash", "scanner", 61)).is_empty());
        std::fs::remove_dir_all(dir).ok();
    }
}
