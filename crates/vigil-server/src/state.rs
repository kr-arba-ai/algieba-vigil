//! Server state: the store (ClickHouse + PostgreSQL) and the in-memory
//! detection pipeline.
//!
//! Per batch: parse -> write logs to ClickHouse -> detectors -> event
//! grouping (under one lock) -> write alerts and events to PostgreSQL.
//! Detector windows live in memory only; after a restart the grouper is
//! rebuilt from recent open events so numbering and grouping continue.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use tracing::{error, info};
use vigil_common::Timestamp;
use vigil_common::alert::Alert;
use vigil_common::event::{ActivityKind, Event, EventActivity};
use vigil_common::ids::EventId;
use vigil_common::log::LogRecord;
use vigil_common::module::{Analyzer, Detector};
use vigil_common::raw::RawLog;
use vigil_detect::group::EventGrouper;
use vigil_detect::bruteforce::{self, BruteForce};
use vigil_detect::catalog::Rules;
use vigil_detect::sigma::SigmaDetector;
use vigil_detect::suricata::SuricataAlerts;
use vigil_store::{Store, StoreError};

use crate::parse;
use crate::soar::{NewAlert, Soar};
use crate::vuln::Vulns;

/// Default for `detect.group_window_secs` in vigil.toml.
pub const GROUP_WINDOW_SECS: u64 = 30 * 60;

#[derive(Clone)]
pub struct AppState {
    pub store: Store,
    /// `None` when no API key is configured; the AI button then says so.
    pub ai: Option<Arc<dyn Analyzer>>,
    /// Failed-login counters (memory only; a restart clears them).
    pub lockout: crate::auth::Lockout,
    /// Aegis: loaded Sigma rules and the on/off switch for every rule.
    pub rules: Rules,
    /// SOAR: playbooks and protected addresses.
    pub soar: Soar,
    /// 취약점: lookups and the host index for the vulnerability risk factor.
    pub vulns: Vulns,
    pipeline: Arc<Mutex<Pipeline>>,
    batches: Arc<AtomicU64>,
}

struct Pipeline {
    detectors: Vec<Box<dyn Detector>>,
    grouper: EventGrouper,
}

/// What one batch changed, to be written to PostgreSQL.
struct Changes {
    /// Latest copy of each touched event, with its group key.
    events: BTreeMap<EventId, (Event, String)>,
    alerts: Vec<(Alert, EventId)>,
    /// History lines: event created, alert added.
    activities: Vec<EventActivity>,
    /// Alerts seen for the first time, for SOAR playbooks.
    new_alerts: Vec<NewAlert>,
}

impl AppState {
    /// Connects detection to the store and restores open events.
    pub async fn new(store: Store, ai: Option<Arc<dyn Analyzer>>, rules: Rules, soar: Soar, vulns: Vulns) -> Result<Self, StoreError> {
        rules.switch.replace_disabled(store.disabled_rules().await?);
        let mut grouper = EventGrouper::new(GROUP_WINDOW_SECS);
        let (recent, max_id) = store.recent_open_events(GROUP_WINDOW_SECS).await?;
        info!(open_events = recent.len(), max_event_id = max_id, "restored event grouping");
        grouper.restore(recent, max_id);
        Ok(Self {
            store,
            ai,
            lockout: Default::default(),
            rules: rules.clone(),
            soar,
            vulns,
            pipeline: Arc::new(Mutex::new(Pipeline {
                detectors: vec![
                    Box::new(BruteForce::with_defaults(bruteforce::SSH)),
                    Box::new(BruteForce::with_defaults(bruteforce::WINDOWS_LOGON)),
                    Box::new(SuricataAlerts::default()),
                    Box::new(SigmaDetector::new(rules)),
                ],
                grouper,
            })),
            batches: Arc::new(AtomicU64::new(0)),
        })
    }

    pub fn batches(&self) -> u64 {
        self.batches.load(Ordering::Relaxed)
    }

    /// Stores the batch. An error means the logs were not stored and the
    /// agent should retry; detection results that fail to save are logged.
    pub async fn ingest(&self, raws: Vec<RawLog>) -> Result<(), StoreError> {
        let now = Timestamp::now();
        let records: Vec<LogRecord> = raws.iter().map(|r| parse::normalize(r, now)).collect();
        self.store.insert_logs(&records).await?;
        self.batches.fetch_add(1, Ordering::Relaxed);

        let changes = self.detect(&records, now);
        for (event, key) in changes.events.values() {
            if let Err(e) = self.store.save_event(event, key).await {
                error!(event = %event.id, error = %e, "saving event failed");
            }
        }
        for (alert, event_id) in &changes.alerts {
            if let Err(e) = self.store.save_alert(alert, *event_id).await {
                error!(alert = %alert.id, error = %e, "saving alert failed");
            }
        }
        for a in &changes.activities {
            if let Err(e) = self.store.add_activity(a).await {
                error!(event = %a.event_id, error = %e, "saving activity failed");
            }
        }
        crate::soar::on_new_alerts(self, &changes.new_alerts, now).await;
        Ok(())
    }

    /// Applies an analyst's change to an event. `base` is the stored copy;
    /// if detection still tracks the event, its copy is used instead (it may
    /// be newer) and updated, so later alerts keep the analyst's change.
    pub fn apply_to_event(&self, base: Event, f: impl Fn(&mut Event)) -> Event {
        let mut p = self.pipeline.lock().expect("pipeline lock poisoned");
        if let Some(ev) = p.grouper.update(base.id, &f) {
            return ev;
        }
        let mut ev = base;
        f(&mut ev);
        ev
    }

    fn detect(&self, records: &[LogRecord], now: Timestamp) -> Changes {
        let mut p = self.pipeline.lock().expect("pipeline lock poisoned");
        let p = &mut *p;
        let mut changes = Changes { events: BTreeMap::new(), alerts: Vec::new(), activities: Vec::new(), new_alerts: Vec::new() };
        for rec in records {
            for det in p.detectors.iter_mut() {
                for alert in det.observe(rec) {
                    if !self.rules.switch.allows(&alert.rule.id.0) {
                        continue;
                    }
                    let is_new_alert = p.grouper.placed(alert.id).is_none();
                    let mut event = p.grouper.add(&alert).clone();
                    if is_new_alert {
                        let (kind, message) = if event.alert_ids.len() == 1 {
                            (ActivityKind::Created, format!("알림 \"{}\"으로 생성", alert.rule.title))
                        } else {
                            (ActivityKind::AlertAdded, format!("알림 \"{}\" 추가", alert.rule.title))
                        };
                        changes.activities.push(EventActivity {
                            event_id: event.id,
                            at: now,
                            actor: "system".into(),
                            kind,
                            message,
                        });
                        changes.new_alerts.push(NewAlert {
                            alert: alert.clone(),
                            event_id: event.id,
                            agent_id: rec.agent.id,
                            hostname: rec.host.name.clone(),
                        });
                    }
                    let destination = rec.destination.as_ref().and_then(|d| d.ip).map(|ip| ip.to_string());
                    if let Some((pts, why)) = self.vulns.risk_for(&alert, &rec.host.name, destination.as_deref())
                        && pts > event.risk.vulnerability
                        && let Some(ev) = p.grouper.update(event.id, |e| e.risk.vulnerability = pts)
                    {
                        changes.activities.push(EventActivity {
                            event_id: ev.id,
                            at: now,
                            actor: "system".into(),
                            kind: ActivityKind::Enriched,
                            message: format!("위험도 취약점 항목 {pts}점: {why}"),
                        });
                        event = ev;
                    }
                    let key = p.grouper.group_key(event.id).unwrap_or_default().to_owned();
                    let id = event.id;
                    changes.events.insert(id, (event, key));
                    // Keep only the last copy of an alert updated twice in one batch.
                    changes.alerts.retain(|(a, _)| a.id != alert.id);
                    changes.alerts.push((alert, id));
                }
            }
        }
        p.grouper.prune(now);
        changes
    }
}
