//! Analyst actions on an event: change status, assign an owner, close with
//! a resolution, add notes. Every change leaves a history line
//! (`event_activities`).
//!
//! The actor is the logged-in account; analysts and admins may change
//! events, viewers may not. The owner must be an active account.

use axum::{Extension, Json};
use axum::extract::{Path, State};
use axum::http::StatusCode;
use serde::Deserialize;
use vigil_common::Timestamp;
use vigil_common::event::{ActivityKind, EventActivity, EventStatus, Resolution};
use vigil_common::ids::EventId;

use vigil_store::Role;

use crate::auth::{CurrentUser, need};
use crate::state::AppState;
use crate::view::{ApiResult, EventDetail, event_detail, parse_event_id, unavailable};

/// `PATCH /api/v1/events/{id}`. Omitted fields stay as they are.
#[derive(Deserialize)]
pub struct EventPatch {
    status: Option<EventStatus>,
    /// Empty string unassigns.
    owner: Option<String>,
    /// Required when closing (unless already set).
    resolution: Option<Resolution>,
}

/// `POST /api/v1/events/{id}/notes`.
#[derive(Deserialize)]
pub struct NoteRequest {
    message: String,
}

pub async fn patch_event(
    State(state): State<AppState>,
    Extension(me): Extension<CurrentUser>,
    Path(id): Path<String>,
    Json(patch): Json<EventPatch>,
) -> ApiResult<EventDetail> {
    need(&me.user, Role::Analyst)?;
    let id = parse_event_id(&id)?;
    let actor = me.user.login.clone();
    let (base, _) = state
        .store
        .event(id)
        .await
        .map_err(unavailable)?
        .ok_or((StatusCode::NOT_FOUND, format!("{id} not found")))?;

    let status = patch.status.unwrap_or(base.status);
    let resolution = if status == EventStatus::Closed { patch.resolution.or(base.resolution) } else { None };
    if status == EventStatus::Closed && resolution.is_none() {
        return Err((StatusCode::BAD_REQUEST, "종료하려면 판정(resolution)이 필요합니다".into()));
    }
    let owner = match patch.owner.as_deref().map(str::trim) {
        Some("") => None,
        Some(o) => Some(o.to_lowercase()),
        None => base.owner.clone(),
    };
    if owner != base.owner
        && let Some(o) = &owner
    {
        let users = state.store.users().await.map_err(unavailable)?;
        if !users.iter().any(|u| u.active && &u.login == o) {
            return Err((StatusCode::BAD_REQUEST, format!("`{o}`은(는) 활성 계정이 아닙니다")));
        }
    }

    let now = Timestamp::now();
    let mut history = Vec::new();
    let mut note = |kind, message: String| history.push(EventActivity { event_id: id, at: now, actor: actor.clone(), kind, message });
    if status != base.status || resolution != base.resolution {
        match (status, resolution) {
            (EventStatus::Closed, Some(r)) => note(ActivityKind::Closed, format!("종료: {}", resolution_ko(r))),
            _ => note(ActivityKind::StatusChanged, format!("상태: {} → {}", status_ko(base.status), status_ko(status))),
        }
    }
    if owner != base.owner {
        note(ActivityKind::Assigned, match &owner {
            Some(o) => format!("담당자: {o}"),
            None => "담당자 해제".into(),
        });
    }
    if history.is_empty() {
        return event_detail(&state, id).await;
    }

    let event = state.apply_to_event(base, |e| {
        e.status = status;
        e.resolution = resolution;
        e.owner = owner.clone();
        e.updated_at = now;
    });
    state.store.update_event(&event).await.map_err(unavailable)?;
    for a in &history {
        state.store.add_activity(a).await.map_err(unavailable)?;
    }
    event_detail(&state, id).await
}

pub async fn add_note(
    State(state): State<AppState>,
    Extension(me): Extension<CurrentUser>,
    Path(id): Path<String>,
    Json(req): Json<NoteRequest>,
) -> ApiResult<EventDetail> {
    need(&me.user, Role::Analyst)?;
    let id: EventId = parse_event_id(&id)?;
    let message = req.message.trim();
    if message.is_empty() {
        return Err((StatusCode::BAD_REQUEST, "메모가 비어 있습니다".into()));
    }
    if state.store.event(id).await.map_err(unavailable)?.is_none() {
        return Err((StatusCode::NOT_FOUND, format!("{id} not found")));
    }
    let a = EventActivity {
        event_id: id,
        at: Timestamp::now(),
        actor: me.user.login.clone(),
        kind: ActivityKind::Note,
        message: message.to_owned(),
    };
    state.store.add_activity(&a).await.map_err(unavailable)?;
    event_detail(&state, id).await
}

fn status_ko(s: EventStatus) -> &'static str {
    match s {
        EventStatus::New => "신규",
        EventStatus::Investigating => "조사 중",
        EventStatus::AwaitingApproval => "승인 대기",
        EventStatus::Closed => "종료",
    }
}

fn resolution_ko(r: Resolution) -> &'static str {
    match r {
        Resolution::TruePositive => "정탐",
        Resolution::FalsePositive => "오탐",
        Resolution::Benign => "정상 활동",
        Resolution::Duplicate => "중복",
    }
}
