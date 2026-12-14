//! Aegis rule API: the rule list with numbers, one rule with its YAML and
//! latest alerts, switching rules on and off, reloading the rule files, and
//! the rule tester.
//!
//! Reading and testing are open to every signed-in role (the tester never
//! changes anything). Switching and reloading need an admin.

use std::collections::HashMap;

use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::Extension;
use serde::{Deserialize, Serialize};
use tracing::{info, warn};
use vigil_common::Timestamp;
use vigil_common::ids::{AgentId, LogId};
use vigil_common::log::LogRecord;
use vigil_common::raw::{RawLog, SourceKind};
use vigil_detect::catalog::{RuleInfo, RuleOrigin, catalog_id};
use vigil_detect::sigma::{self, EventSource, LoadError, RuleSet, SigmaRule};
use vigil_store::{Role, RuleStat};

use crate::auth::{CurrentUser, need};
use crate::parse;
use crate::state::AppState;
use crate::view::{AlertRow, ApiError, ApiResult, unavailable};

/// Alerts are counted over this many days, verdicts over [`VERDICT_DAYS`].
const RECENT_DAYS: u32 = 7;
const VERDICT_DAYS: u32 = 30;

pub fn log_load(set: &RuleSet) {
    info!(dir = %set.dir.display(), rules = set.rules.len(), errors = set.errors.len(), "loaded Sigma rules");
    for e in &set.errors {
        warn!(file = %e.file, "rule skipped: {}", e.message);
    }
}

#[derive(Serialize)]
pub struct RuleRow {
    #[serde(flatten)]
    info: RuleInfo,
    enabled: bool,
    stats: Numbers,
}

#[derive(Serialize, Default)]
struct Numbers {
    alerts_recent: u64,
    recent_days: u32,
    last_alert: Option<Timestamp>,
    closed_events: u64,
    false_positives: u64,
    verdict_days: u32,
}

#[derive(Serialize)]
pub struct RuleList {
    rules: Vec<RuleRow>,
    /// Files or rules that did not load.
    errors: Vec<LoadError>,
    dir: String,
}

/// Sums per-alert-rule numbers into catalog entries (Suricata signatures
/// into one entry).
fn numbers_by_catalog(stats: Vec<RuleStat>) -> HashMap<String, Numbers> {
    let mut out: HashMap<String, Numbers> = HashMap::new();
    for s in stats {
        let n = out.entry(catalog_id(&s.rule_id).to_owned()).or_default();
        n.alerts_recent += s.alerts_recent;
        n.last_alert = n.last_alert.max(s.last_alert);
        n.closed_events += s.closed_events;
        n.false_positives += s.false_positives;
    }
    out
}

fn row(state: &AppState, info: RuleInfo, numbers: &mut HashMap<String, Numbers>) -> RuleRow {
    let mut stats = numbers.remove(&info.id).unwrap_or_default();
    stats.recent_days = RECENT_DAYS;
    stats.verdict_days = VERDICT_DAYS;
    RuleRow { enabled: state.rules.switch.is_enabled(&info.id), info, stats }
}

/// `GET /api/v1/rules`
pub async fn list(State(state): State<AppState>) -> ApiResult<RuleList> {
    let mut numbers = numbers_by_catalog(state.store.rule_stats(RECENT_DAYS, VERDICT_DAYS).await.map_err(unavailable)?);
    let set = state.rules.current();
    let rules = state.rules.catalog().into_iter().map(|info| row(&state, info, &mut numbers)).collect();
    Ok(Json(RuleList { rules, errors: set.errors.clone(), dir: set.dir.display().to_string() }))
}

#[derive(Serialize)]
pub struct RuleDetail {
    #[serde(flatten)]
    rule: RuleRow,
    /// The rule as written; `None` for built-in rules.
    yaml: Option<String>,
    alerts: Vec<AlertRow>,
}

fn not_found(id: &str) -> ApiError {
    (StatusCode::NOT_FOUND, format!("룰 `{id}`이(가) 없습니다"))
}

/// `GET /api/v1/rules/{id}`
pub async fn detail(State(state): State<AppState>, Path(id): Path<String>) -> ApiResult<RuleDetail> {
    let info = state.rules.info(&id).ok_or_else(|| not_found(&id))?;
    let (prefix, exact) = match &info.origin {
        RuleOrigin::Builtin { prefix } => (prefix.clone(), false),
        RuleOrigin::Sigma { .. } => (id.clone(), true),
    };
    let yaml = state.rules.current().get(&id).map(|r| r.yaml.clone());
    let alerts = state.store.rule_alerts(&prefix, exact, 20).await.map_err(unavailable)?;
    let mut numbers = numbers_by_catalog(state.store.rule_stats(RECENT_DAYS, VERDICT_DAYS).await.map_err(unavailable)?);
    let rule = row(&state, info, &mut numbers);
    Ok(Json(RuleDetail { rule, yaml, alerts: crate::view::rows(alerts) }))
}

#[derive(Deserialize)]
pub struct RulePatch {
    enabled: bool,
}

/// `PATCH /api/v1/rules/{id}` `{ "enabled": false }` (admin)
pub async fn patch(
    State(state): State<AppState>,
    Extension(me): Extension<CurrentUser>,
    Path(id): Path<String>,
    Json(p): Json<RulePatch>,
) -> Result<StatusCode, ApiError> {
    need(&me.user, Role::Admin)?;
    state.rules.info(&id).ok_or_else(|| not_found(&id))?;
    state.store.set_rule_enabled(&id, p.enabled, &me.user.login).await.map_err(unavailable)?;
    state.rules.switch.set(&id, p.enabled);
    info!(rule = %id, enabled = p.enabled, by = %me.user.login, "rule switched");
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Serialize)]
pub struct ReloadResult {
    rules: usize,
    errors: Vec<LoadError>,
}

/// `POST /api/v1/rules/reload` (admin): reads the rule directory again.
pub async fn reload(State(state): State<AppState>, Extension(me): Extension<CurrentUser>) -> ApiResult<ReloadResult> {
    need(&me.user, Role::Admin)?;
    let set = state.rules.reload();
    log_load(&set);
    Ok(Json(ReloadResult { rules: set.rules.len(), errors: set.errors.clone() }))
}

/// What to test. The log is a stored one (`log_id`) or a pasted raw line
/// (`source` + `line`). The rule is a draft (`yaml`), one loaded rule
/// (`rule_id`), or, with neither, every loaded rule.
#[derive(Deserialize)]
pub struct TestRequest {
    rule_id: Option<String>,
    yaml: Option<String>,
    log_id: Option<LogId>,
    source: Option<SourceKind>,
    line: Option<String>,
    /// Host name for a pasted line whose format has none (Suricata).
    hostname: Option<String>,
}

#[derive(Serialize)]
pub struct TestResult {
    id: String,
    title: String,
    level: vigil_common::alert::RuleLevel,
    /// False for a draft, or a rule switched off.
    enabled: bool,
    logsource_ok: bool,
    matched: bool,
    /// rsigma's explain trace, passed through as JSON.
    trace: serde_json::Value,
}

#[derive(Serialize)]
pub struct TestResponse {
    log: LogRecord,
    /// The document rules are matched against.
    fields: serde_json::Value,
    source: EventSource,
    /// Rules evaluated.
    tested: usize,
    /// With a single rule or a draft: that rule. With all rules: the ones
    /// that matched.
    results: Vec<TestResult>,
}

fn bad(msg: impl Into<String>) -> ApiError {
    (StatusCode::BAD_REQUEST, msg.into())
}

/// `POST /api/v1/rules/test`
pub async fn test(State(state): State<AppState>, Json(req): Json<TestRequest>) -> ApiResult<TestResponse> {
    let log = match (req.log_id, req.source, req.line.as_deref().map(str::trim).filter(|l| !l.is_empty())) {
        (Some(id), _, _) => state
            .store
            .logs_by_ids(&[id], 1)
            .await
            .map_err(unavailable)?
            .into_iter()
            .next()
            .ok_or_else(|| (StatusCode::NOT_FOUND, "그 로그를 찾지 못했습니다".to_owned()))?,
        (None, Some(source), Some(line)) => {
            let now = Timestamp::now();
            let raw = RawLog {
                agent_id: AgentId::new(),
                source,
                collected_at: now,
                hostname: req.hostname.clone().unwrap_or_else(|| "test-host".into()),
                payload: line.to_owned(),
            };
            parse::normalize(&raw, now)
        }
        _ => return Err(bad("로그 id 또는 (소스 종류 + 로그 줄)을 주세요")),
    };
    let fields = sigma::fields(&log);
    let source = EventSource::of(&log);

    let draft;
    let set = state.rules.current();
    let (rules, single): (Vec<&SigmaRule>, bool) = if let Some(yaml) = req.yaml.as_deref().filter(|y| !y.trim().is_empty()) {
        let (parsed, errors) = sigma::parse_rules(yaml, "draft");
        if parsed.is_empty() {
            let msg = errors.iter().map(|e| e.message.as_str()).collect::<Vec<_>>().join("; ");
            return Err(bad(if msg.is_empty() { "룰이 없습니다".to_owned() } else { format!("룰을 읽지 못했습니다: {msg}") }));
        }
        draft = parsed;
        (draft.iter().collect(), true)
    } else if let Some(id) = req.rule_id.as_deref() {
        match set.get(id) {
            Some(r) => (vec![r], true),
            None if state.rules.info(id).is_some() => {
                return Err(bad("내장 룰(임계치)은 로그 한 줄로 시험할 수 없습니다"));
            }
            None => return Err(not_found(id)),
        }
    } else {
        (set.rules.iter().collect(), false)
    };

    let is_draft = req.yaml.as_deref().is_some_and(|y| !y.trim().is_empty());
    let mut results = Vec::new();
    for r in &rules {
        let ex = sigma::explain(r, &source, &fields);
        if !single && !ex.matched {
            continue;
        }
        results.push(TestResult {
            id: r.info.id.clone(),
            title: r.info.title.clone(),
            level: r.info.level,
            enabled: !is_draft && state.rules.switch.is_enabled(&r.info.id),
            logsource_ok: ex.logsource_ok,
            matched: ex.matched,
            trace: serde_json::to_value(&ex.trace).unwrap_or_default(),
        });
    }
    Ok(Json(TestResponse { log, fields, source, tested: rules.len(), results }))
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;
    use vigil_detect::catalog::Rules;

    fn shipped() -> Rules {
        Rules::load(&PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../rules/sigma"))
    }

    fn hits(rules: &Rules, source: SourceKind, line: &str) -> Vec<String> {
        let now = Timestamp::now();
        let raw = RawLog { agent_id: AgentId::new(), source, collected_at: now, hostname: "h".into(), payload: line.into() };
        let log = parse::normalize(&raw, now);
        let doc = sigma::fields(&log);
        let src = EventSource::of(&log);
        rules.current().rules.iter().filter(|r| sigma::explain(r, &src, &doc).matched).map(|r| r.info.id.clone()).collect()
    }

    fn win(id: &str, data: &str) -> String {
        format!(
            "<Event><System><Provider Name='Microsoft-Windows-Security-Auditing'/><EventID>{id}</EventID>\
             <TimeCreated SystemTime='2026-12-11T13:20:00Z'/><Channel>Security</Channel><Computer>WIN-01</Computer></System>\
             <EventData>{data}</EventData></Event>"
        )
    }

    #[test]
    fn real_lines_hit_the_right_rules() {
        let rules = shipped();
        let linux = |l: &str| hits(&rules, SourceKind::LinuxAuthLog, l);
        let windows = |id: &str, d: &str| hits(&rules, SourceKind::WindowsEventLog, &win(id, d));

        assert_eq!(linux("2026-12-11T09:49:06+00:00 w1 sudo:   bob : PWD=/home/bob ; USER=root ; COMMAND=/bin/bash"), ["aegis-lnx-sudo-shell"]);
        assert!(linux("2026-12-11T09:49:06+00:00 w1 sudo:   bob : PWD=/home/bob ; USER=root ; COMMAND=/usr/bin/apt update").is_empty());
        assert_eq!(linux("2026-12-11T09:49:06+00:00 w1 sudo:   bob : PWD=/ ; USER=root ; COMMAND=/usr/bin/cat /etc/shadow"), ["aegis-lnx-sudo-sensitive-file"]);
        assert_eq!(linux("2026-12-11T09:50:00+00:00 w1 useradd[812]: new user: name=backdoor, UID=1001, GID=1001, home=/home/backdoor, shell=/bin/bash"), ["aegis-lnx-user-added"]);
        assert_eq!(linux("2026-12-11T09:50:00+00:00 w1 usermod[813]: add 'backdoor' to group 'sudo'"), ["aegis-lnx-admin-group-add"]);

        assert_eq!(windows("1102", "<Data Name='SubjectUserName'>admin</Data>"), ["aegis-win-security-log-cleared"]);
        let ps = "<Data Name='SubjectUserName'>admin</Data><Data Name='NewProcessName'>C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe</Data>\
                  <Data Name='ParentProcessName'>C:\\Windows\\explorer.exe</Data><Data Name='CommandLine'>powershell.exe -nop -enc SQBFAFgA</Data>";
        assert_eq!(windows("4688", ps), ["aegis-win-encoded-powershell"]);
        let who = "<Data Name='NewProcessName'>C:\\Windows\\System32\\whoami.exe</Data><Data Name='CommandLine'>whoami /all</Data>";
        assert_eq!(windows("4688", who), ["aegis-win-recon"]);
        let add = "<Data Name='NewProcessName'>C:\\Windows\\System32\\net.exe</Data><Data Name='CommandLine'>net user backdoor P@ss /add</Data>";
        assert_eq!(windows("4688", add), ["aegis-win-net-user-add"]);
        let grp = "<Data Name='MemberName'>-</Data><Data Name='TargetUserName'>Administrators</Data><Data Name='TargetSid'>S-1-5-32-544</Data>";
        assert_eq!(windows("4732", grp), ["aegis-win-admin-group-add"]);
        // A Windows rule never runs on Linux lines and the reverse.
        assert!(windows("4625", "<Data Name='TargetUserName'>root</Data><Data Name='LogonType'>3</Data>").is_empty());
    }
}
