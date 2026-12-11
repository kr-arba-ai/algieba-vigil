//! SOAR: playbook proposals, analyst approval, and the agent command queue.
//!
//! Flow: a new alert -> matching playbooks propose an action (`proposed`)
//! -> an analyst approves (`approved`) or declines -> the agent on that host
//! picks it up on its next poll (`sent`) -> reports the result
//! (`succeeded` / `failed` / `rejected`). A block lifts itself on the host
//! when its time is up; "해제" lifts it earlier. Every step leaves a line in
//! the event's history.
//!
//! - `GET  /api/v1/actions?event=&limit=`: actions, newest first
//! - `POST /api/v1/actions/{id}/approve` · `/decline` · `/release` (analyst+)
//! - `GET  /api/v1/playbooks`, `POST /api/v1/playbooks/reload` (admin)
//! - `POST /api/v1/agent/poll` (agents): results in, commands out

use std::path::{Path as FsPath, PathBuf};
use std::sync::{Arc, RwLock};

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::{Extension, Json};
use serde::{Deserialize, Serialize};
use tracing::{error, info, warn};
use vigil_common::Timestamp;
use vigil_common::alert::Alert;
use vigil_common::command::{ActionStatus, AgentPoll, PollReply, ResponseAction, ResponseCommand};
use vigil_common::event::{ActivityKind, EventActivity};
use vigil_common::ids::{AgentId, CommandId, EventId};
use vigil_soar::playbook::LoadError;
use vigil_soar::{Decision, Guard, Playbook, PlaybookSet, propose};
use vigil_store::{ActionRecord, Role};

use crate::auth::{CurrentUser, need};
use crate::state::AppState;
use crate::view::{ApiResult, parse_event_id, unavailable};

/// Loaded playbooks (swapped whole on reload) and the protected addresses.
#[derive(Clone)]
pub struct Soar {
    set: Arc<RwLock<Arc<PlaybookSet>>>,
    dir: PathBuf,
    pub guard: Arc<Guard>,
}

impl Soar {
    pub fn load(dir: &FsPath, guard: Guard) -> Self {
        let set = PlaybookSet::load_dir(dir);
        log_load(&set, &guard);
        Self { set: Arc::new(RwLock::new(Arc::new(set))), dir: dir.to_owned(), guard: Arc::new(guard) }
    }

    pub fn current(&self) -> Arc<PlaybookSet> {
        self.set.read().expect("playbook lock poisoned").clone()
    }

    pub fn reload(&self) -> Arc<PlaybookSet> {
        let set = Arc::new(PlaybookSet::load_dir(&self.dir));
        log_load(&set, &self.guard);
        *self.set.write().expect("playbook lock poisoned") = set.clone();
        set
    }
}

fn log_load(set: &PlaybookSet, guard: &Guard) {
    let enabled = set.playbooks.iter().filter(|p| p.enabled).count();
    info!(dir = %set.dir, playbooks = set.playbooks.len(), enabled, protected = ?guard.protected(), "SOAR playbooks loaded");
    for e in &set.errors {
        warn!(file = %e.file, error = %e.message, "playbook not loaded");
    }
}

/// A brand-new alert and where its triggering log came from.
pub struct NewAlert {
    pub alert: Alert,
    pub event_id: EventId,
    pub agent_id: AgentId,
    pub hostname: String,
}

/// Runs playbooks on new alerts. Failures are logged; detection goes on.
pub async fn on_new_alerts(state: &AppState, alerts: &[NewAlert], now: Timestamp) {
    let set = state.soar.current();
    if !set.playbooks.iter().any(|p| p.enabled) {
        return;
    }
    for n in alerts {
        for d in propose(&set, &state.soar.guard, &n.alert) {
            let (pb_title, message) = match d {
                Decision::Skip { playbook, reason } => (playbook.title, format!("건너뜀: {reason}")),
                Decision::Propose { playbook, action, reason } => {
                    match state.store.action_open(n.agent_id, action.kind(), &action.target()).await {
                        Ok(true) => continue, // already pending or in force
                        Ok(false) => {}
                        Err(e) => {
                            error!(error = %e, "checking open actions failed");
                            continue;
                        }
                    }
                    let mut rec = ActionRecord::new(n.agent_id, &n.hostname, action, reason, now);
                    rec.event_id = Some(n.event_id);
                    rec.alert_id = Some(n.alert.id);
                    rec.playbook_id = Some(playbook.id);
                    rec.playbook_title = Some(playbook.title.clone());
                    if let Err(e) = state.store.insert_action(&rec).await {
                        error!(error = %e, "saving proposed action failed");
                        continue;
                    }
                    info!(action = %rec.id, host = %rec.hostname, what = %rec.action.describe(), "action proposed");
                    (playbook.title, format!("{} ({}) 제안, 승인 대기", rec.action.describe(), rec.hostname))
                }
            };
            history(state, Some(n.event_id), "system", format!("플레이북 \"{pb_title}\": {message}"), now).await;
        }
    }
}

async fn history(state: &AppState, event: Option<EventId>, actor: &str, message: String, at: Timestamp) {
    let Some(event_id) = event else { return };
    let a = EventActivity { event_id, at, actor: actor.into(), kind: ActivityKind::PlaybookStep, message };
    if let Err(e) = state.store.add_activity(&a).await {
        error!(event = %event_id, error = %e, "saving action history failed");
    }
}

// ---------- screens ----------

#[derive(Serialize)]
pub struct ActionView {
    #[serde(flatten)]
    record: ActionRecord,
    /// Korean one-liner, e.g. "10.0.0.9 1시간 차단".
    label: String,
    /// A block the host enforces now ("해제" button).
    in_force: bool,
}

#[derive(Serialize)]
pub struct ActionList {
    actions: Vec<ActionView>,
    /// Over the returned rows.
    pending: usize,
    in_force: usize,
}

#[derive(Deserialize)]
pub struct ActionQuery {
    event: Option<String>,
    limit: Option<u32>,
}

pub async fn list(State(state): State<AppState>, Query(q): Query<ActionQuery>) -> ApiResult<ActionList> {
    let event = q.event.as_deref().filter(|s| !s.is_empty()).map(parse_event_id).transpose()?;
    expire(&state, Timestamp::now()).await;
    let rows = state.store.actions(event, q.limit.unwrap_or(200).clamp(1, 1000)).await.map_err(unavailable)?;
    let now = Timestamp::now();
    let actions: Vec<ActionView> = rows.into_iter().map(|r| view(r, now)).collect();
    Ok(Json(ActionList {
        pending: actions.iter().filter(|a| a.record.status == ActionStatus::Proposed).count(),
        in_force: actions.iter().filter(|a| a.in_force).count(),
        actions,
    }))
}

fn view(record: ActionRecord, now: Timestamp) -> ActionView {
    ActionView { label: record.action.describe(), in_force: record.in_force(now), record }
}

async fn find(state: &AppState, id: &str) -> Result<ActionRecord, (StatusCode, String)> {
    let id = uuid_of(id)?;
    state.store.action(id).await.map_err(unavailable)?.ok_or((StatusCode::NOT_FOUND, "조치를 찾을 수 없습니다".into()))
}

fn uuid_of(id: &str) -> Result<CommandId, (StatusCode, String)> {
    id.parse().map(CommandId).map_err(|_| (StatusCode::BAD_REQUEST, format!("`{id}`는 조치 id가 아닙니다")))
}

/// Can this host's agent run commands at all?
async fn agent_ready(state: &AppState, agent_id: AgentId) -> Result<(), (StatusCode, String)> {
    let agents = state.store.agents().await.map_err(unavailable)?;
    match agents.iter().find(|a| a.agent_id == agent_id.to_string()) {
        Some(a) if a.response => Ok(()),
        Some(a) => Err((
            StatusCode::CONFLICT,
            format!("{}의 에이전트는 대응 기능이 꺼져 있어 실행할 수 없습니다 (agent.toml [response] enabled)", a.hostname),
        )),
        None => Err((StatusCode::CONFLICT, "이 조치를 실행할 에이전트가 하트비트를 보낸 적이 없습니다".into())),
    }
}

#[derive(Deserialize, Default)]
pub struct DecideBody {
    /// Optional note, kept in the history line.
    #[serde(default)]
    note: String,
}

pub async fn approve(
    State(state): State<AppState>,
    Extension(me): Extension<CurrentUser>,
    Path(id): Path<String>,
) -> ApiResult<ActionView> {
    need(&me.user, Role::Analyst)?;
    let a = find(&state, &id).await?;
    if a.status != ActionStatus::Proposed {
        return Err((StatusCode::CONFLICT, "이미 처리된 조치입니다".into()));
    }
    if let ResponseAction::BlockIp { ip, .. } = &a.action
        && let Err(why) = state.soar.guard.check(*ip)
    {
        return Err((StatusCode::BAD_REQUEST, format!("{ip}는 {why}라 차단할 수 없습니다")));
    }
    agent_ready(&state, a.agent_id).await?;
    let now = Timestamp::now();
    let done = state
        .store
        .decide_action(a.id, true, &me.user.login, now)
        .await
        .map_err(unavailable)?
        .ok_or((StatusCode::CONFLICT, "이미 처리된 조치입니다".into()))?;
    info!(action = %done.id, by = %me.user.login, "action approved");
    history(&state, done.event_id, &me.user.login, format!("조치 승인: {} ({}), 에이전트 실행 대기", done.action.describe(), done.hostname), now).await;
    Ok(Json(view(done, now)))
}

pub async fn decline(
    State(state): State<AppState>,
    Extension(me): Extension<CurrentUser>,
    Path(id): Path<String>,
    body: Option<Json<DecideBody>>,
) -> ApiResult<ActionView> {
    need(&me.user, Role::Analyst)?;
    let id = uuid_of(&id)?;
    let note = body.map(|b| b.0.note.trim().to_owned()).unwrap_or_default();
    let now = Timestamp::now();
    let done = state
        .store
        .decide_action(id, false, &me.user.login, now)
        .await
        .map_err(unavailable)?
        .ok_or((StatusCode::CONFLICT, "이미 처리됐거나 없는 조치입니다".into()))?;
    let why = if note.is_empty() { String::new() } else { format!(" — {note}") };
    history(&state, done.event_id, &me.user.login, format!("조치 거절: {}{why}", done.action.describe()), now).await;
    Ok(Json(view(done, now)))
}

/// Lifts a block in force before its time: queues an unblock (no approval
/// needed to undo).
pub async fn release(
    State(state): State<AppState>,
    Extension(me): Extension<CurrentUser>,
    Path(id): Path<String>,
) -> ApiResult<ActionView> {
    need(&me.user, Role::Analyst)?;
    let block = find(&state, &id).await?;
    let now = Timestamp::now();
    let ResponseAction::BlockIp { ip, .. } = block.action else {
        return Err((StatusCode::BAD_REQUEST, "차단 조치만 해제할 수 있습니다".into()));
    };
    if !block.in_force(now) {
        return Err((StatusCode::CONFLICT, "지금 적용 중인 차단이 아닙니다".into()));
    }
    let unblock = ResponseAction::UnblockIp { ip };
    if state.store.action_open(block.agent_id, unblock.kind(), &unblock.target()).await.map_err(unavailable)? {
        return Err((StatusCode::CONFLICT, "이미 해제를 요청했습니다".into()));
    }
    agent_ready(&state, block.agent_id).await?;
    let mut rec = ActionRecord::new(block.agent_id, &block.hostname, unblock, format!("{}가 차단을 일찍 해제", me.user.login), now);
    rec.event_id = block.event_id;
    rec.parent_id = Some(block.id);
    rec.decided_by = Some(me.user.login.clone());
    rec.decided_at = Some(now);
    state.store.insert_action(&rec).await.map_err(unavailable)?;
    history(&state, rec.event_id, &me.user.login, format!("차단 해제 요청: {ip} ({})", rec.hostname), now).await;
    Ok(Json(view(rec, now)))
}

async fn expire(state: &AppState, now: Timestamp) {
    match state.store.expire_actions(now).await {
        Ok(gone) => {
            for a in gone {
                warn!(action = %a.id, host = %a.hostname, "approved action expired; agent did not poll");
                history(state, a.event_id, "system", format!("조치 만료: {} ({}), 에이전트가 가져가지 않음", a.action.describe(), a.hostname), now).await;
            }
        }
        Err(e) => error!(error = %e, "expiring actions failed"),
    }
}

// ---------- playbooks ----------

#[derive(Serialize)]
pub struct PlaybookList {
    dir: String,
    playbooks: Vec<Playbook>,
    errors: Vec<LoadError>,
    /// `VIGIL_SOAR_PROTECT`: never blocked.
    protected: Vec<String>,
}

pub async fn playbooks(State(state): State<AppState>) -> ApiResult<PlaybookList> {
    Ok(Json(playbook_list(&state, &state.soar.current())))
}

fn playbook_list(state: &AppState, set: &PlaybookSet) -> PlaybookList {
    PlaybookList {
        dir: set.dir.clone(),
        playbooks: set.playbooks.clone(),
        errors: set.errors.clone(),
        protected: state.soar.guard.protected(),
    }
}

pub async fn reload(State(state): State<AppState>, Extension(me): Extension<CurrentUser>) -> ApiResult<PlaybookList> {
    need(&me.user, Role::Admin)?;
    let set = state.soar.reload();
    info!(by = %me.user.login, "playbooks reloaded");
    Ok(Json(playbook_list(&state, &set)))
}

// ---------- agents ----------

/// Agents with `[response] enabled` call this every few seconds.
pub async fn poll(State(state): State<AppState>, Json(p): Json<AgentPoll>) -> Result<Json<PollReply>, (StatusCode, String)> {
    let now = Timestamp::now();
    for o in &p.outcomes {
        let status = ActionStatus::from(o.status);
        let detail = o.detail.chars().take(2000).collect::<String>();
        let Some(done) = state.store.finish_action(o.command_id, p.agent_id, status, &detail, now).await.map_err(unavailable)? else {
            warn!(command = %o.command_id, agent = %p.agent_id, "result for an unknown or finished command ignored");
            continue;
        };
        info!(action = %done.id, host = %done.hostname, status = status.as_str(), %detail, "action finished");
        if status == ActionStatus::Succeeded
            && let Some(parent) = done.parent_id
        {
            state.store.mark_released(parent, now).await.map_err(unavailable)?;
        }
        let word = match status {
            ActionStatus::Succeeded => "완료",
            ActionStatus::Rejected => "에이전트가 거부",
            _ => "실패",
        };
        let actor = format!("agent:{}", done.hostname);
        history(&state, done.event_id, &actor, format!("조치 {word}: {} — {detail}", done.action.describe()), now).await;
    }
    expire(&state, now).await;
    let commands = state
        .store
        .take_commands(p.agent_id, now)
        .await
        .map_err(unavailable)?
        .into_iter()
        .map(|a| ResponseCommand {
            id: a.id,
            agent_id: a.agent_id,
            expires_at: a.expires_at(),
            action: a.action,
            event_id: a.event_id,
            playbook_run: None,
            requested_at: a.proposed_at,
            approved_by: a.decided_by,
        })
        .collect::<Vec<_>>();
    if !commands.is_empty() {
        info!(agent = %p.agent_id, n = commands.len(), "commands handed to agent");
    }
    Ok(Json(PollReply { commands }))
}
