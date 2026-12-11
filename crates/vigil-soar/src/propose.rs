//! Alert -> proposed actions. Pure: the server stores the proposals and
//! drops ones that duplicate an action already pending or in force.

use std::net::IpAddr;

use serde::Serialize;
use vigil_common::alert::Alert;
use vigil_common::command::ResponseAction;
use vigil_common::entity::{Entity, EntityRole};

use crate::guard::Guard;
use crate::playbook::{ActionSpec, Playbook, PlaybookSet};

#[derive(Debug, Clone, Serialize)]
pub struct PlaybookRef {
    pub id: String,
    pub title: String,
}

impl From<&Playbook> for PlaybookRef {
    fn from(p: &Playbook) -> Self {
        Self { id: p.id.clone(), title: p.title.clone() }
    }
}

#[derive(Debug, Clone)]
pub enum Decision {
    Propose { playbook: PlaybookRef, action: ResponseAction, reason: String },
    /// The playbook matched but cannot act; the reason goes to the event history.
    Skip { playbook: PlaybookRef, reason: String },
}

/// What every matching playbook wants to do about `alert`.
pub fn propose(set: &PlaybookSet, guard: &Guard, alert: &Alert) -> Vec<Decision> {
    set.matching(alert)
        .map(|pb| {
            let playbook = PlaybookRef::from(pb);
            match &pb.action {
                ActionSpec::BlockIp { duration_secs } => {
                    let Some(ip) = source_ip(alert) else {
                        return Decision::Skip { playbook, reason: "알림에 출발지 IP가 없어 차단할 대상이 없습니다".into() };
                    };
                    if let Err(why) = guard.check(ip) {
                        return Decision::Skip { playbook, reason: format!("{ip}는 {why}라 차단하지 않습니다") };
                    }
                    Decision::Propose {
                        playbook,
                        action: ResponseAction::BlockIp { ip, duration_secs: *duration_secs },
                        reason: format!("알림 \"{}\"의 출발지", alert.rule.title),
                    }
                }
            }
        })
        .collect()
}

fn source_ip(alert: &Alert) -> Option<IpAddr> {
    alert.entities.iter().find_map(|e| match (&e.entity, e.role) {
        (Entity::Ip(ip), EntityRole::Source) => Some(*ip),
        _ => None,
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use vigil_common::Timestamp;
    use vigil_common::alert::{RuleKind, RuleLevel, RuleRef};
    use vigil_common::entity::EntityRef;
    use vigil_common::ids::{AlertId, RuleId};

    use super::*;
    use crate::playbook::parse;

    pub fn alert(rule: &str, level: RuleLevel) -> Alert {
        let now = Timestamp::now();
        Alert {
            id: AlertId::new(),
            rule: RuleRef { id: RuleId(rule.into()), title: "SSH 무차별 대입".into(), level, kind: RuleKind::Threshold, techniques: vec![] },
            detected_at: now,
            first_seen: now,
            last_seen: now,
            log_ids: vec![],
            entities: vec![],
            group_key: "k".into(),
            enrichment: Default::default(),
        }
    }

    fn with_source(mut a: Alert, ip: &str) -> Alert {
        a.entities.push(EntityRef { entity: Entity::Ip(ip.parse().unwrap()), role: EntityRole::Source });
        a
    }

    #[test]
    fn proposes_blocks_and_explains_skips() {
        let pb = parse("id: b\ntitle: 차단\nwhen:\n  rules: [r]\naction:\n  type: block_ip\n  duration: 1h\n", "b.yml").unwrap();
        let set = PlaybookSet { playbooks: vec![pb], ..Default::default() };
        let guard = Guard::from_list("192.168.1.10").unwrap();

        let d = propose(&set, &guard, &with_source(alert("r", RuleLevel::High), "10.10.0.148"));
        assert!(matches!(&d[..], [Decision::Propose { action: ResponseAction::BlockIp { duration_secs: 3600, .. }, .. }]));

        let d = propose(&set, &guard, &with_source(alert("r", RuleLevel::High), "192.168.1.10"));
        assert!(matches!(&d[..], [Decision::Skip { reason, .. }] if reason.contains("보호 목록")));

        let d = propose(&set, &guard, &alert("r", RuleLevel::High));
        assert!(matches!(&d[..], [Decision::Skip { .. }]));

        assert!(propose(&set, &guard, &with_source(alert("other", RuleLevel::High), "10.0.0.1")).is_empty());
    }
}
