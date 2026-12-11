//! Read endpoints: JSON for stats, logs (ClickHouse), alerts and events
//! (PostgreSQL), and a small auto-refreshing HTML page. Temporary until the
//! React UI exists.
//!
//! Terms on screen: 로그 = log records, 알림 = alerts, 이벤트 = events.

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::Html;
use serde::{Deserialize, Serialize};
use tracing::error;
use vigil_common::alert::Alert;
use vigil_common::entity::{Entity, EntityRole};
use vigil_common::event::{Event, EventActivity};
use vigil_common::ids::EventId;
use vigil_common::log::LogRecord;
use vigil_store::{LogFilter, SourceStats, StoreError};

use crate::state::AppState;

#[derive(Deserialize)]
pub struct LogsQuery {
    limit: Option<usize>,
    /// `event.action`, e.g. `logon-failed`.
    action: Option<String>,
    source_ip: Option<String>,
    /// `host.name`.
    host: Option<String>,
}

#[derive(Deserialize)]
pub struct LimitQuery {
    limit: Option<usize>,
}

/// An event with the values the list screen shows precomputed.
#[derive(Serialize)]
pub struct EventView {
    #[serde(flatten)]
    event: Event,
    risk_score: u8,
    /// "62 높음".
    risk_label: String,
    source_ips: Vec<String>,
    destination_ips: Vec<String>,
    user_names: Vec<String>,
    hosts: Vec<String>,
    alert_count: usize,
}

impl From<Event> for EventView {
    fn from(event: Event) -> Self {
        let score = event.score();
        let pick = |want: fn(&Entity, EntityRole) -> bool| -> Vec<String> {
            event.entities.iter().filter(|e| want(&e.entity, e.role)).map(|e| e.entity.to_string()).collect()
        };
        Self {
            risk_score: score.value(),
            risk_label: format!("{} {}", score.value(), score.severity().label_ko()),
            source_ips: pick(|e, role| matches!(e, Entity::Ip(_)) && role == EntityRole::Source),
            destination_ips: pick(|e, role| matches!(e, Entity::Ip(_)) && role == EntityRole::Destination),
            user_names: pick(|e, _| matches!(e, Entity::User(_))),
            hosts: pick(|e, _| matches!(e, Entity::Host(_))),
            alert_count: event.alert_ids.len(),
            event,
        }
    }
}

#[derive(Serialize)]
pub struct EventDetail {
    #[serde(flatten)]
    event: EventView,
    alerts: Vec<AlertRow>,
    /// History, oldest first.
    activities: Vec<EventActivity>,
}

/// An alert plus the event it was grouped into.
#[derive(Serialize)]
pub struct AlertRow {
    #[serde(flatten)]
    alert: Alert,
    event_id: EventId,
}

fn rows(v: Vec<(Alert, EventId)>) -> Vec<AlertRow> {
    v.into_iter().map(|(alert, event_id)| AlertRow { alert, event_id }).collect()
}

#[derive(Serialize)]
pub struct Stats {
    total_logs: u64,
    /// Logs a parser recognized (have `event.action`).
    total_parsed: u64,
    /// Batches accepted since this server process started.
    total_batches: u64,
    total_alerts: u64,
    total_events: u64,
    open_events: u64,
    sources: Vec<SourceStats>,
}

pub type ApiError = (StatusCode, String);
pub type ApiResult<T> = Result<Json<T>, ApiError>;

pub fn unavailable(e: StoreError) -> ApiError {
    error!(error = %e, "storage query failed");
    (StatusCode::SERVICE_UNAVAILABLE, format!("storage: {e}"))
}

pub async fn stats(State(state): State<AppState>) -> ApiResult<Stats> {
    let logs = state.store.log_stats().await.map_err(unavailable)?;
    let meta = state.store.meta_counts().await.map_err(unavailable)?;
    Ok(Json(Stats {
        total_logs: logs.total,
        total_parsed: logs.parsed,
        total_batches: state.batches(),
        total_alerts: meta.alerts,
        total_events: meta.events,
        open_events: meta.open_events,
        sources: logs.sources,
    }))
}

pub async fn logs(State(state): State<AppState>, Query(q): Query<LogsQuery>) -> ApiResult<Vec<LogRecord>> {
    let nonempty = |s: Option<String>| s.filter(|v| !v.trim().is_empty()).map(|v| v.trim().to_owned());
    let filter = LogFilter { action: nonempty(q.action), source_ip: nonempty(q.source_ip), host: nonempty(q.host) };
    let limit = q.limit.unwrap_or(100).min(1_000);
    Ok(Json(state.store.logs(&filter, limit).await.map_err(unavailable)?))
}

pub async fn alerts(State(state): State<AppState>, Query(q): Query<LimitQuery>) -> ApiResult<Vec<AlertRow>> {
    let limit = q.limit.unwrap_or(100).min(1_000);
    Ok(Json(rows(state.store.alerts(limit).await.map_err(unavailable)?)))
}

pub async fn events(State(state): State<AppState>, Query(q): Query<LimitQuery>) -> ApiResult<Vec<EventView>> {
    let limit = q.limit.unwrap_or(100).min(1_000);
    let events = state.store.events(limit).await.map_err(unavailable)?;
    Ok(Json(events.into_iter().map(EventView::from).collect()))
}

/// Accepts `EVT-0001` or `1`.
pub fn parse_event_id(id: &str) -> Result<EventId, ApiError> {
    id.parse().map_err(|_| (StatusCode::BAD_REQUEST, format!("bad event id `{id}`")))
}

pub async fn event(State(state): State<AppState>, Path(id): Path<String>) -> ApiResult<EventDetail> {
    event_detail(&state, parse_event_id(&id)?).await
}

/// The event with its alerts and history, as stored.
pub async fn event_detail(state: &AppState, id: EventId) -> ApiResult<EventDetail> {
    let (event, alerts) = state
        .store
        .event(id)
        .await
        .map_err(unavailable)?
        .ok_or((StatusCode::NOT_FOUND, format!("{id} not found")))?;
    let activities = state.store.activities(id).await.map_err(unavailable)?;
    Ok(Json(EventDetail { event: event.into(), alerts: rows(alerts), activities }))
}

pub async fn page() -> Html<&'static str> {
    Html(include_str!("page.html"))
}
