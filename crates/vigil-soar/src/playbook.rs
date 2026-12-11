//! Playbook files: `playbooks/*.yml`, one playbook per file.
//!
//! ```yaml
//! id: block-ssh-brute-force
//! title: SSH 무차별 대입 출발지 차단
//! description: ...
//! enabled: true
//! when:
//!   rules: [vigil-ssh-brute-force, "suricata-*"]   # alert rule ids, `*` = prefix
//!   min_level: high                                # optional
//! action:
//!   type: block_ip      # only block_ip for now
//!   duration: 1h        # 30m, 2h, 1d; at most 1d
//! ```
//!
//! The action always waits for an analyst's approval, and goes to the agent
//! on the host whose log raised the alert.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use vigil_common::alert::{Alert, RuleLevel};

/// Longest block a playbook may ask for.
pub const MAX_DURATION_SECS: u64 = 86_400;

#[derive(Debug, Clone, Serialize)]
pub struct Playbook {
    pub id: String,
    pub title: String,
    pub description: String,
    pub enabled: bool,
    pub rules: Vec<String>,
    pub min_level: Option<RuleLevel>,
    pub action: ActionSpec,
    pub file: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ActionSpec {
    BlockIp { duration_secs: u64 },
}

impl Playbook {
    /// Does this playbook react to `alert`?
    pub fn matches(&self, alert: &Alert) -> bool {
        let id = alert.rule.id.0.as_str();
        self.enabled
            && self.min_level.is_none_or(|l| alert.rule.level >= l)
            && self.rules.iter().any(|r| match r.strip_suffix('*') {
                Some(prefix) => id.starts_with(prefix),
                None => id == r,
            })
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct LoadError {
    pub file: String,
    pub message: String,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct PlaybookSet {
    pub dir: String,
    pub playbooks: Vec<Playbook>,
    pub errors: Vec<LoadError>,
}

impl PlaybookSet {
    /// Reads every `*.yml`/`*.yaml` in `dir` (not recursive). Bad files are
    /// reported, the rest still load. A missing directory is one error.
    pub fn load_dir(dir: &Path) -> Self {
        let mut set = Self { dir: dir.display().to_string(), ..Default::default() };
        let entries = match std::fs::read_dir(dir) {
            Ok(e) => e,
            Err(e) => {
                set.errors.push(LoadError { file: set.dir.clone(), message: format!("폴더를 읽지 못했습니다: {e}") });
                return set;
            }
        };
        let mut files: Vec<PathBuf> = entries
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| p.extension().is_some_and(|x| x == "yml" || x == "yaml"))
            .collect();
        files.sort();
        for path in files {
            let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
            let parsed = std::fs::read_to_string(&path).map_err(|e| e.to_string()).and_then(|t| parse(&t, &name));
            match parsed {
                Ok(pb) if set.playbooks.iter().any(|p| p.id == pb.id) => {
                    set.errors.push(LoadError { file: name, message: format!("id `{}`가 다른 파일과 겹칩니다", pb.id) });
                }
                Ok(pb) => set.playbooks.push(pb),
                Err(message) => set.errors.push(LoadError { file: name, message }),
            }
        }
        set
    }

    /// Playbooks that react to `alert`.
    pub fn matching<'a>(&'a self, alert: &'a Alert) -> impl Iterator<Item = &'a Playbook> + 'a {
        self.playbooks.iter().filter(move |p| p.matches(alert))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    id: String,
    title: String,
    #[serde(default)]
    description: String,
    #[serde(default = "yes")]
    enabled: bool,
    when: When,
    action: ActionFile,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct When {
    rules: Vec<String>,
    #[serde(default)]
    min_level: Option<RuleLevel>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ActionFile {
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    duration: Option<String>,
}

fn yes() -> bool {
    true
}

/// Parses one playbook file. `file` is only recorded for display.
pub fn parse(text: &str, file: &str) -> Result<Playbook, String> {
    let f: File = yaml_serde::from_str(text).map_err(|e| e.to_string())?;
    if f.id.trim().is_empty() || f.title.trim().is_empty() {
        return Err("id와 title이 필요합니다".into());
    }
    if f.when.rules.is_empty() {
        return Err("when.rules에 룰 id가 하나 이상 필요합니다".into());
    }
    let action = match f.action.kind.as_str() {
        "block_ip" => {
            let d = f.action.duration.as_deref().ok_or("block_ip에는 duration이 필요합니다")?;
            ActionSpec::BlockIp { duration_secs: parse_duration(d)? }
        }
        other => return Err(format!("아직 지원하지 않는 동작입니다: `{other}` (block_ip만 가능)")),
    };
    Ok(Playbook {
        id: f.id,
        title: f.title,
        description: f.description,
        enabled: f.enabled,
        rules: f.when.rules,
        min_level: f.when.min_level,
        action,
        file: file.into(),
    })
}

/// `30m`, `1h`, `1d`, `90s` -> seconds. Between 1 minute and 1 day.
pub fn parse_duration(s: &str) -> Result<u64, String> {
    let s = s.trim();
    let bad = || format!("`{s}`는 기간이 아닙니다 (예: 30m, 1h, 1d)");
    let split = s.find(|c: char| !c.is_ascii_digit()).ok_or_else(bad)?;
    let n: u64 = s[..split].parse().map_err(|_| bad())?;
    let unit = match &s[split..] {
        "s" => 1,
        "m" => 60,
        "h" => 3_600,
        "d" => 86_400,
        _ => return Err(bad()),
    };
    let secs = n * unit;
    if !(60..=MAX_DURATION_SECS).contains(&secs) {
        return Err(format!("`{s}`: 기간은 1분 이상 1일 이하여야 합니다"));
    }
    Ok(secs)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "id: t\ntitle: 테스트\nwhen:\n  rules: [vigil-ssh-brute-force, \"suricata-*\"]\n  min_level: high\naction:\n  type: block_ip\n  duration: 1h\n";

    #[test]
    fn parses_and_matches() {
        let p = parse(SAMPLE, "t.yml").unwrap();
        assert!(matches!(p.action, ActionSpec::BlockIp { duration_secs: 3600 }));
        let mut a = crate::propose::tests::alert("vigil-ssh-brute-force", RuleLevel::High);
        assert!(p.matches(&a));
        a.rule.id.0 = "suricata-2001219".into();
        assert!(p.matches(&a));
        a.rule.level = RuleLevel::Medium;
        assert!(!p.matches(&a), "below min_level");
        a.rule.id.0 = "aegis-lnx-sudo-shell".into();
        a.rule.level = RuleLevel::Critical;
        assert!(!p.matches(&a));
    }

    #[test]
    fn rejects_bad_files() {
        assert!(parse(&SAMPLE.replace("block_ip", "isolate_host"), "x").unwrap_err().contains("지원하지"));
        assert!(parse(&SAMPLE.replace("1h", "2d"), "x").is_err());
        assert!(parse(&SAMPLE.replace("1h", "soon"), "x").is_err());
        assert!(parse(&format!("{SAMPLE}extra: 1\n"), "x").is_err());
        assert_eq!(parse_duration("30m"), Ok(1800));
        assert_eq!(parse_duration("1d"), Ok(86_400));
    }

    #[test]
    fn repo_playbooks_load() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../playbooks");
        let set = PlaybookSet::load_dir(&dir);
        assert!(set.errors.is_empty(), "{:?}", set.errors);
        assert!(!set.playbooks.is_empty());
    }
}
