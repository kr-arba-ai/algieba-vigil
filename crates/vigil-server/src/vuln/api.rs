//! 취약점 API.
//!
//! - `POST /api/v1/agent/inventory` (agents): package list in, lookup starts
//! - `GET  /api/v1/vulns`: hosts and their vulnerabilities, each with the
//!   events it relates to (and their handling state)
//! - `GET  /api/v1/events/{id}/vulns`: vulnerabilities of the hosts an event
//!   touches, most relevant first
//! - `POST /api/v1/vulns/rescan` (analyst+): look every host up again now
//!   (runs in the background; answers 204 at once)
//!
//! A vulnerability relates to an event when the event involves its host
//! and either an alert names its CVE (`cve`) or an alert is about the
//! service its package provides (`service`, e.g. SSH -> openssh).

use std::collections::{HashMap, HashSet};

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::{Extension, Json};
use serde::Serialize;
use tracing::{error, info};
use vigil_common::Timestamp;
use vigil_common::alert::Alert;
use vigil_common::entity::{Entity, EntityRole};
use vigil_common::event::{Event, EventStatus};
use vigil_common::ids::EventId;
use vigil_common::inventory::Inventory;
use vigil_store::{HostInventory, HostVuln, Role};
use vigil_vuln::{ecosystem, link};

use super::HostIndex;
use crate::auth::{CurrentUser, need};
use crate::state::AppState;
use crate::view::{ApiResult, parse_event_id, unavailable};

/// Largest package list accepted from one agent.
const MAX_PACKAGES: usize = 20_000;
/// Recent events considered for links on the vulnerability list.
const EVENTS_SCANNED: usize = 500;
const ALERTS_SCANNED: usize = 5_000;
/// Other notable vulnerabilities shown on an event besides the related ones.
const EVENT_TOP_OTHERS: usize = 5;

// ---------- agents ----------

pub async fn inventory(State(state): State<AppState>, Json(inv): Json<Inventory>) -> Result<StatusCode, (StatusCode, String)> {
    if inv.packages.len() > MAX_PACKAGES {
        return Err((StatusCode::PAYLOAD_TOO_LARGE, format!("packages: at most {MAX_PACKAGES}")));
    }
    let eco = ecosystem::osv_ecosystem(&inv.os_id, &inv.os_version);
    state.store.save_inventory(&inv, eco.as_deref(), Timestamp::now()).await.map_err(unavailable)?;
    info!(agent = %inv.agent_id, host = %inv.hostname, packages = inv.packages.len(), ecosystem = ?eco, "inventory received");
    let (vulns, store, agent) = (state.vulns.clone(), state.store.clone(), inv.agent_id);
    tokio::spawn(async move { vulns.scan(&store, agent).await });
    Ok(StatusCode::ACCEPTED)
}

pub async fn rescan(State(state): State<AppState>, Extension(me): Extension<CurrentUser>) -> Result<StatusCode, (StatusCode, String)> {
    need(&me.user, Role::Analyst)?;
    info!(by = %me.user.login, "vulnerability rescan requested");
    let (vulns, store) = (state.vulns.clone(), state.store.clone());
    tokio::spawn(async move { vulns.rescan_all(&store).await });
    Ok(StatusCode::NO_CONTENT)
}

// ---------- event links ----------

/// What in an event can tie it to a vulnerability.
struct EventLinks {
    event: Event,
    /// Lower-case host names the index knows.
    hosts: HashSet<String>,
    cves: HashSet<String>,
    packages: HashSet<&'static str>,
}

fn links(idx: &HostIndex, event: Event, alerts: &[&Alert]) -> EventLinks {
    let mut hosts = HashSet::new();
    for e in &event.entities {
        let key = match (&e.entity, e.role) {
            (Entity::Host(h), _) => idx.host_for(h),
            (Entity::Ip(ip), EntityRole::Destination) => idx.host_for(&ip.to_string()),
            _ => None,
        };
        hosts.extend(key);
    }
    let mut cves = HashSet::new();
    let mut packages = HashSet::new();
    for a in alerts {
        cves.extend(link::cves_in(&format!("{} {}", a.rule.id.0, a.rule.title)));
        packages.extend(link::service_packages(&a.rule.id.0, &a.rule.title).iter().copied());
    }
    EventLinks { event, hosts, cves, packages }
}

/// `cve` or `service` if `v` relates to the event.
fn relate(l: &EventLinks, v: &HostVuln) -> Option<&'static str> {
    if !l.hosts.contains(&v.hostname.to_ascii_lowercase()) {
        return None;
    }
    if v.cve.as_ref().is_some_and(|c| l.cves.contains(c)) {
        Some("cve")
    } else if l.packages.contains(v.package.as_str()) {
        Some("service")
    } else {
        None
    }
}

// ---------- list ----------

#[derive(Serialize)]
pub struct VulnList {
    /// Lookups on (`VIGIL_VULN_ONLINE`).
    online: bool,
    hosts: Vec<HostView>,
    vulns: Vec<VulnRow>,
}

#[derive(Serialize)]
struct HostView {
    #[serde(flatten)]
    inv: HostInventory,
    total: usize,
    kev: usize,
    /// CVSS 9.0 and above.
    critical: usize,
    /// Vulnerabilities tied to an open event.
    under_attack: usize,
}

#[derive(Serialize)]
pub struct VulnRow {
    #[serde(flatten)]
    vuln: HostVuln,
    events: Vec<RelatedEvent>,
}

#[derive(Serialize)]
struct RelatedEvent {
    id: EventId,
    title: String,
    status: EventStatus,
    owner: Option<String>,
    risk_score: u8,
    open: bool,
    /// `cve` or `service`.
    why: &'static str,
}

pub async fn list(State(state): State<AppState>) -> ApiResult<VulnList> {
    let store = &state.store;
    let inventories = store.inventories().await.map_err(unavailable)?;
    let vulns = store.host_vulns(None).await.map_err(unavailable)?;
    let events = store.events(EVENTS_SCANNED).await.map_err(unavailable)?;
    let alerts = store.alerts(ALERTS_SCANNED).await.map_err(unavailable)?;

    let mut by_event: HashMap<EventId, Vec<&Alert>> = HashMap::new();
    for (a, ev) in &alerts {
        by_event.entry(*ev).or_default().push(a);
    }
    let linked: Vec<EventLinks> = {
        let idx = state.vulns.index();
        events
            .into_iter()
            .map(|e| {
                let alerts = by_event.get(&e.id).map(Vec::as_slice).unwrap_or_default();
                links(&idx, e, alerts)
            })
            .filter(|l| !l.hosts.is_empty())
            .collect()
    };

    let mut rows: Vec<VulnRow> = vulns
        .into_iter()
        .map(|v| {
            let mut events: Vec<RelatedEvent> = linked
                .iter()
                .filter_map(|l| {
                    let why = relate(l, &v)?;
                    let e = &l.event;
                    Some(RelatedEvent {
                        id: e.id,
                        title: e.title.clone(),
                        status: e.status,
                        owner: e.owner.clone(),
                        risk_score: e.score().value(),
                        open: e.is_open(),
                        why,
                    })
                })
                .collect();
            events.sort_by_key(|e| (!e.open, e.why != "cve", std::cmp::Reverse(e.id.0)));
            VulnRow { vuln: v, events }
        })
        .collect();
    let open = |r: &VulnRow| r.events.iter().any(|e| e.open);
    let cve_hit = |r: &VulnRow| r.events.iter().any(|e| e.why == "cve");
    rows.sort_by(|a, b| {
        (open(b), cve_hit(b), b.vuln.kev)
            .cmp(&(open(a), cve_hit(a), a.vuln.kev))
            .then(b.vuln.cvss.unwrap_or(0.0).total_cmp(&a.vuln.cvss.unwrap_or(0.0)))
    });

    let hosts = inventories
        .into_iter()
        .map(|inv| {
            let mine: Vec<&VulnRow> = rows.iter().filter(|r| r.vuln.agent_id == inv.agent_id).collect();
            HostView {
                total: mine.len(),
                kev: mine.iter().filter(|r| r.vuln.kev).count(),
                critical: mine.iter().filter(|r| r.vuln.cvss.is_some_and(|c| c >= 9.0)).count(),
                under_attack: mine.iter().filter(|r| open(r)).count(),
                inv,
            }
        })
        .collect();
    Ok(Json(VulnList { online: state.vulns.online(), hosts, vulns: rows }))
}

// ---------- one event ----------

#[derive(Serialize)]
pub struct EventVulns {
    online: bool,
    /// Hosts of the event that reported an inventory.
    hosts: Vec<EventHost>,
    /// Related first (`cve`, `service`), then KEV, then the worst others (`top`).
    items: Vec<EventVulnItem>,
    /// CVE ids the event's alerts name.
    alert_cves: Vec<String>,
}

#[derive(Serialize)]
struct EventHost {
    hostname: String,
    agent_id: String,
    total: usize,
    kev: usize,
    scanned_at: Option<String>,
    scan_error: Option<String>,
}

#[derive(Serialize)]
struct EventVulnItem {
    #[serde(flatten)]
    vuln: HostVuln,
    /// `cve`, `service`, `kev` or `top`.
    why: &'static str,
}

pub async fn for_event(State(state): State<AppState>, Path(id): Path<String>) -> ApiResult<EventVulns> {
    let id = parse_event_id(&id)?;
    let (event, alerts) = state.store.event(id).await.map_err(unavailable)?.ok_or((StatusCode::NOT_FOUND, "no such event".into()))?;
    let alert_refs: Vec<&Alert> = alerts.iter().map(|(a, _)| a).collect();
    let l = links(&state.vulns.index(), event, &alert_refs);
    let mut alert_cves: Vec<String> = l.cves.iter().cloned().collect();
    alert_cves.sort();

    let mut hosts = Vec::new();
    let mut items = Vec::new();
    for inv in state.store.inventories().await.map_err(unavailable)? {
        if !l.hosts.contains(&inv.hostname.to_ascii_lowercase()) {
            continue;
        }
        let Ok(agent) = inv.agent_id.parse() else { continue };
        let vulns = state.store.host_vulns(Some(vigil_common::ids::AgentId(agent))).await.map_err(|e| {
            error!(error = %e, "host vulnerabilities query failed");
            unavailable(e)
        })?;
        hosts.push(EventHost {
            hostname: inv.hostname.clone(),
            agent_id: inv.agent_id.clone(),
            total: vulns.len(),
            kev: vulns.iter().filter(|v| v.kev).count(),
            scanned_at: inv.scanned_at.clone(),
            scan_error: inv.scan_error.clone(),
        });
        // `host_vulns` is already KEV first, then CVSS.
        let mut others = 0;
        for v in vulns {
            let why = match relate(&l, &v) {
                Some(w) => w,
                None if v.kev => "kev",
                None if others < EVENT_TOP_OTHERS && v.cvss.is_some_and(|c| c >= 7.0) => {
                    others += 1;
                    "top"
                }
                None => continue,
            };
            items.push(EventVulnItem { vuln: v, why });
        }
    }
    let rank = |w: &str| match w {
        "cve" => 0,
        "service" => 1,
        "kev" => 2,
        _ => 3,
    };
    items.sort_by(|a, b| rank(a.why).cmp(&rank(b.why)).then(b.vuln.cvss.unwrap_or(0.0).total_cmp(&a.vuln.cvss.unwrap_or(0.0))));
    Ok(Json(EventVulns { online: state.vulns.online(), hosts, items, alert_cves }))
}
