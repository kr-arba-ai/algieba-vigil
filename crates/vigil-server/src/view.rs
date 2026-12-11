//! Read endpoints: JSON for stats, logs, alerts and events, and a small
//! auto-refreshing HTML page. Temporary until the React UI exists.
//!
//! Terms on screen: 로그 = log records, 알림 = alerts, 이벤트 = events.

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::Html;
use serde::{Deserialize, Serialize};
use vigil_common::entity::Entity;
use vigil_common::event::Event;
use vigil_common::ids::EventId;
use vigil_common::log::LogRecord;

use crate::state::{AlertRow, AppState, LogFilter, Stats};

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
    user_names: Vec<String>,
    hosts: Vec<String>,
    alert_count: usize,
}

impl From<Event> for EventView {
    fn from(event: Event) -> Self {
        let score = event.score();
        let pick = |f: fn(&Entity) -> Option<String>| -> Vec<String> {
            event.entities.iter().filter_map(|e| f(&e.entity)).collect()
        };
        Self {
            risk_score: score.value(),
            risk_label: format!("{} {}", score.value(), score.severity().label_ko()),
            source_ips: pick(|e| matches!(e, Entity::Ip(_)).then(|| e.to_string())),
            user_names: pick(|e| matches!(e, Entity::User(_)).then(|| e.to_string())),
            hosts: pick(|e| matches!(e, Entity::Host(_)).then(|| e.to_string())),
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
}

pub async fn stats(State(state): State<AppState>) -> Json<Stats> {
    Json(state.stats())
}

pub async fn logs(State(state): State<AppState>, Query(q): Query<LogsQuery>) -> Json<Vec<LogRecord>> {
    let nonempty = |s: Option<String>| s.filter(|v| !v.trim().is_empty()).map(|v| v.trim().to_owned());
    let filter = LogFilter { action: nonempty(q.action), source_ip: nonempty(q.source_ip), host: nonempty(q.host) };
    Json(state.recent(q.limit.unwrap_or(100).min(1_000), &filter))
}

pub async fn alerts(State(state): State<AppState>, Query(q): Query<LimitQuery>) -> Json<Vec<AlertRow>> {
    Json(state.alerts(q.limit.unwrap_or(100).min(1_000)))
}

pub async fn events(State(state): State<AppState>) -> Json<Vec<EventView>> {
    Json(state.events().into_iter().map(EventView::from).collect())
}

/// Accepts `EVT-0001` or `1`.
pub async fn event(State(state): State<AppState>, Path(id): Path<String>) -> Result<Json<EventDetail>, StatusCode> {
    let id: EventId = id.parse().map_err(|_| StatusCode::BAD_REQUEST)?;
    let (event, alerts) = state.event(id).ok_or(StatusCode::NOT_FOUND)?;
    Ok(Json(EventDetail { event: event.into(), alerts }))
}

pub async fn page() -> Html<&'static str> {
    Html(include_str!("page.html"))
}
