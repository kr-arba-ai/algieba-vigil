//! Every rule the server runs, in one list: Sigma rules from files plus the
//! built-in threshold rules. Also the on/off switch that detection checks.
//!
//! A built-in entry can stand for many alert rule ids: `vigil-suricata`
//! covers every `suricata-<sid>`, and a brute-force entry covers its
//! "then success" follow-up. Matching is by prefix ([`Builtin::prefix`]).

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

use serde::Serialize;
use vigil_common::alert::{RuleKind, RuleLevel};

use crate::bruteforce;
use crate::sigma::RuleSet;

#[derive(Debug, Clone, Serialize)]
pub struct RuleInfo {
    pub id: String,
    pub title: String,
    pub level: RuleLevel,
    pub kind: RuleKind,
    pub origin: RuleOrigin,
    pub techniques: Vec<String>,
    pub tactics: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// `product / service / category` as written, for display.
    pub logsource: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub falsepositives: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub author: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub references: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum RuleOrigin {
    /// Path relative to the rule directory.
    Sigma { file: String },
    /// Compiled into the server.
    Builtin { prefix: String },
}

struct Builtin {
    id: &'static str,
    /// Alert rule ids starting with this belong to the entry.
    prefix: &'static str,
    title: &'static str,
    level: RuleLevel,
    kind: RuleKind,
    techniques: &'static [&'static str],
    logsource: &'static str,
    description: &'static str,
}

const BUILTINS: &[Builtin] = &[
    Builtin {
        id: bruteforce::SSH.rule_id,
        prefix: bruteforce::SSH.rule_id,
        title: "SSH 무차별 대입",
        level: RuleLevel::High,
        kind: RuleKind::Threshold,
        techniques: &["T1110.001"],
        logsource: "linux / auth",
        description: "같은 출발지 IP에서 5분 안에 서로 다른 연결 5개 이상이 로그인에 실패하면 알림. 이어서 성공하면 치명 알림을 하나 더 냅니다.",
    },
    Builtin {
        id: bruteforce::WINDOWS_LOGON.rule_id,
        prefix: bruteforce::WINDOWS_LOGON.rule_id,
        title: "Windows 로그온 무차별 대입",
        level: RuleLevel::High,
        kind: RuleKind::Threshold,
        techniques: &["T1110"],
        logsource: "windows / security",
        description: "네트워크·RDP 로그온(유형 3, 8, 10) 실패가 같은 출발지에서 5분 안에 5번 이상이면 알림. 이어서 성공하면 치명 알림.",
    },
    Builtin {
        id: "vigil-suricata",
        prefix: "suricata-",
        title: "Suricata IDS 알림",
        level: RuleLevel::High,
        kind: RuleKind::Single,
        techniques: &[],
        logsource: "suricata / eve",
        description: "Suricata가 낸 alert를 그대로 알림으로 만듭니다. 같은 시그니처·출발지는 5분 동안 한 알림으로 묶습니다. 수준은 Suricata severity(1 높음, 2 중간, 3 낮음)를 따릅니다.",
    },
];

fn builtin_info(b: &Builtin) -> RuleInfo {
    RuleInfo {
        id: b.id.into(),
        title: b.title.into(),
        level: b.level,
        kind: b.kind,
        origin: RuleOrigin::Builtin { prefix: b.prefix.into() },
        techniques: b.techniques.iter().map(|t| (*t).to_owned()).collect(),
        tactics: Vec::new(),
        description: Some(b.description.into()),
        logsource: b.logsource.into(),
        falsepositives: Vec::new(),
        author: None,
        status: None,
        references: Vec::new(),
    }
}

/// Catalog id that an alert's rule id belongs to.
pub fn catalog_id(alert_rule_id: &str) -> &str {
    BUILTINS.iter().find(|b| alert_rule_id.starts_with(b.prefix)).map_or(alert_rule_id, |b| b.id)
}

/// Rules switched off, by catalog id. Shared by detection and the API.
#[derive(Clone, Default)]
pub struct RuleSwitch(Arc<RwLock<HashSet<String>>>);

impl RuleSwitch {
    pub fn is_enabled(&self, catalog_id: &str) -> bool {
        !self.0.read().expect("switch lock").contains(catalog_id)
    }

    /// Whether an alert with this rule id may be raised.
    pub fn allows(&self, alert_rule_id: &str) -> bool {
        self.is_enabled(catalog_id(alert_rule_id))
    }

    pub fn set(&self, catalog_id: &str, enabled: bool) {
        let mut off = self.0.write().expect("switch lock");
        if enabled {
            off.remove(catalog_id);
        } else {
            off.insert(catalog_id.to_owned());
        }
    }

    pub fn replace_disabled(&self, ids: impl IntoIterator<Item = String>) {
        *self.0.write().expect("switch lock") = ids.into_iter().collect();
    }
}

/// The loaded rule files and the switch, cheap to clone. Reloading swaps
/// the whole set; a detector picks up the new set on its next log.
#[derive(Clone)]
pub struct Rules {
    set: Arc<RwLock<Arc<RuleSet>>>,
    pub switch: RuleSwitch,
    dir: PathBuf,
}

impl Rules {
    pub fn load(dir: &Path) -> Self {
        Self { set: Arc::new(RwLock::new(Arc::new(RuleSet::load_dir(dir)))), switch: RuleSwitch::default(), dir: dir.to_owned() }
    }

    pub fn current(&self) -> Arc<RuleSet> {
        self.set.read().expect("rules lock").clone()
    }

    pub fn reload(&self) -> Arc<RuleSet> {
        let fresh = Arc::new(RuleSet::load_dir(&self.dir));
        *self.set.write().expect("rules lock") = fresh.clone();
        fresh
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Built-ins first, then Sigma rules in file order.
    pub fn catalog(&self) -> Vec<RuleInfo> {
        let set = self.current();
        BUILTINS.iter().map(builtin_info).chain(set.rules.iter().map(|r| r.info.clone())).collect()
    }

    pub fn info(&self, id: &str) -> Option<RuleInfo> {
        BUILTINS.iter().find(|b| b.id == id).map(builtin_info).or_else(|| self.current().get(id).map(|r| r.info.clone()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn switch_covers_builtin_prefixes() {
        let s = RuleSwitch::default();
        assert!(s.allows("suricata-2001219"));
        s.set("vigil-suricata", false);
        assert!(!s.allows("suricata-2001219"));
        s.set(bruteforce::SSH.rule_id, false);
        assert!(!s.allows(bruteforce::SSH.success_rule_id));
        assert!(s.allows("aegis-linux-sudo-shell"));
        s.set("vigil-suricata", true);
        assert!(s.allows("suricata-1"));
    }
}
