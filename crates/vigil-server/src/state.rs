//! In-memory state: recent normalized logs, per host/source counters, alerts
//! and events. Stand-in until vigil-store writes to ClickHouse and Postgres.
//!
//! Pipeline per batch: parse -> detectors -> event grouping, all under one
//! lock so alerts and events stay consistent with the logs that made them.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::{Arc, Mutex};

use serde::Serialize;
use vigil_common::Timestamp;
use vigil_common::alert::Alert;
use vigil_common::event::Event;
use vigil_common::ids::{AlertId, EventId};
use vigil_common::log::LogRecord;
use vigil_common::module::Detector;
use vigil_common::raw::RawLog;
use vigil_detect::group::EventGrouper;
use vigil_detect::ssh::SshBruteForce;

use crate::parse;

/// Default for `detect.group_window_secs` in vigil.toml.
const GROUP_WINDOW_SECS: u64 = 30 * 60;

#[derive(Clone)]
pub struct AppState {
    inner: Arc<Mutex<Inner>>,
}

struct Inner {
    capacity: usize,
    recent: VecDeque<LogRecord>,
    total_logs: u64,
    total_parsed: u64,
    total_batches: u64,
    /// Key: (hostname, dataset).
    per_source: BTreeMap<(String, &'static str), SourceStats>,
    detectors: Vec<Box<dyn Detector>>,
    grouper: EventGrouper,
    /// In detection order; updated alerts are replaced in place.
    alerts: Vec<AlertRow>,
    alert_index: HashMap<AlertId, usize>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SourceStats {
    pub hostname: String,
    pub dataset: &'static str,
    pub agent_id: String,
    pub count: u64,
    pub last_seen: Timestamp,
}

#[derive(Debug, Serialize)]
pub struct Stats {
    pub total_logs: u64,
    /// Logs a parser recognized (have `event.action`).
    pub total_parsed: u64,
    pub total_batches: u64,
    pub total_alerts: usize,
    pub total_events: usize,
    pub open_events: usize,
    pub sources: Vec<SourceStats>,
}

/// An alert plus the event it was grouped into.
#[derive(Debug, Clone, Serialize)]
pub struct AlertRow {
    #[serde(flatten)]
    pub alert: Alert,
    pub event_id: EventId,
}

/// Log filters for `GET /api/v1/logs`. Empty fields match everything.
#[derive(Debug, Default)]
pub struct LogFilter {
    pub action: Option<String>,
    pub source_ip: Option<String>,
    pub host: Option<String>,
}

impl LogFilter {
    fn matches(&self, r: &LogRecord) -> bool {
        self.action.as_deref().is_none_or(|a| r.event.action.as_deref() == Some(a))
            && self.host.as_deref().is_none_or(|h| r.host.name == h)
            && self.source_ip.as_deref().is_none_or(|ip| {
                r.source.as_ref().and_then(|s| s.ip).is_some_and(|x| x.to_string() == ip)
            })
    }
}

impl AppState {
    pub fn new(capacity: usize) -> Self {
        Self {
            inner: Arc::new(Mutex::new(Inner {
                capacity,
                recent: VecDeque::with_capacity(capacity),
                total_logs: 0,
                total_parsed: 0,
                total_batches: 0,
                per_source: BTreeMap::new(),
                detectors: vec![Box::new(SshBruteForce::default())],
                grouper: EventGrouper::new(GROUP_WINDOW_SECS),
                alerts: Vec::new(),
                alert_index: HashMap::new(),
            })),
        }
    }

    pub fn push_batch(&self, logs: Vec<RawLog>) {
        let now = Timestamp::now();
        let mut g = self.inner.lock().expect("state lock poisoned");
        let g = &mut *g;
        g.total_batches += 1;
        g.total_logs += logs.len() as u64;
        for raw in logs {
            let key = (raw.hostname.clone(), raw.source.dataset());
            let entry = g.per_source.entry(key).or_insert_with(|| SourceStats {
                hostname: raw.hostname.clone(),
                dataset: raw.source.dataset(),
                agent_id: raw.agent_id.to_string(),
                count: 0,
                last_seen: now,
            });
            entry.count += 1;
            entry.last_seen = now;
            entry.agent_id = raw.agent_id.to_string();

            let rec = parse::normalize(&raw, now);
            if rec.event.action.is_some() {
                g.total_parsed += 1;
            }
            for det in g.detectors.iter_mut() {
                for alert in det.observe(&rec) {
                    let event_id = g.grouper.add(&alert);
                    let row = AlertRow { alert, event_id };
                    match g.alert_index.get(&row.alert.id) {
                        Some(&i) => g.alerts[i] = row,
                        None => {
                            g.alert_index.insert(row.alert.id, g.alerts.len());
                            g.alerts.push(row);
                        }
                    }
                }
            }

            if g.recent.len() == g.capacity {
                g.recent.pop_front();
            }
            g.recent.push_back(rec);
        }
    }

    pub fn stats(&self) -> Stats {
        let g = self.inner.lock().expect("state lock poisoned");
        let events = g.grouper.events();
        Stats {
            total_logs: g.total_logs,
            total_parsed: g.total_parsed,
            total_batches: g.total_batches,
            total_alerts: g.alerts.len(),
            total_events: events.len(),
            open_events: events.iter().filter(|e| e.is_open()).count(),
            sources: g.per_source.values().cloned().collect(),
        }
    }

    /// Newest first.
    pub fn recent(&self, limit: usize, filter: &LogFilter) -> Vec<LogRecord> {
        let g = self.inner.lock().expect("state lock poisoned");
        g.recent.iter().rev().filter(|r| filter.matches(r)).take(limit).cloned().collect()
    }

    /// Newest first.
    pub fn alerts(&self, limit: usize) -> Vec<AlertRow> {
        let g = self.inner.lock().expect("state lock poisoned");
        g.alerts.iter().rev().take(limit).cloned().collect()
    }

    /// Newest first.
    pub fn events(&self) -> Vec<Event> {
        let g = self.inner.lock().expect("state lock poisoned");
        g.grouper.events().iter().rev().cloned().collect()
    }

    /// The event and its alerts.
    pub fn event(&self, id: EventId) -> Option<(Event, Vec<AlertRow>)> {
        let g = self.inner.lock().expect("state lock poisoned");
        let ev = g.grouper.get(id)?.clone();
        let alerts = ev
            .alert_ids
            .iter()
            .filter_map(|a| g.alert_index.get(a).map(|&i| g.alerts[i].clone()))
            .collect();
        Some((ev, alerts))
    }
}
