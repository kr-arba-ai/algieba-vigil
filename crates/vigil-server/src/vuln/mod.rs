//! 취약점: package inventories in, OSV lookups, KEV/EPSS, and an in-memory
//! index that detection uses to add the vulnerability risk factor.
//!
//! Flow: an agent reports packages (`POST /api/v1/agent/inventory`, every
//! 6 h) -> the server looks the source packages up on OSV.dev (advisories
//! cached a week) -> stores what the host has now -> refreshes KEV (daily)
//! and EPSS for those CVEs -> rebuilds the index. Hosts not looked up for a
//! day are looked up again (checked hourly, so restarts do not delay it),
//! since new advisories appear without package changes. An advisory is
//! fetched again whenever OSV reports a newer `modified` time for it (new
//! fix, new score), so the cache never goes stale.
//!
//! `VIGIL_VULN_ONLINE=0` turns lookups off (inventories are still kept).

pub mod api;

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use tokio::task::JoinSet;
use tracing::{error, info, warn};
use vigil_common::Timestamp;
use vigil_common::alert::Alert;
use vigil_common::ids::AgentId;
use vigil_store::{CveIntel, NewAdvisory, Store};
use vigil_vuln::intel::Kev;
use vigil_vuln::osv::Hit;
use vigil_vuln::{ecosystem, intel, link, osv};

/// KEV catalogue and EPSS scores are refreshed after this.
const INTEL_TTL_SECS: i64 = 86_400;
/// A host is looked up again when its last lookup is older than this.
const RESCAN_AFTER_SECS: i64 = 86_400;
/// How often hosts due for a lookup are searched for.
const RESCAN_CHECK: Duration = Duration::from_secs(3600);
/// Parallel advisory fetches.
const FETCH_PARALLEL: usize = 8;

/// When the KEV catalogue was downloaded, and the catalogue.
type KevCache = (Timestamp, Arc<HashMap<String, Kev>>);

#[derive(Clone)]
pub struct Vulns {
    inner: Arc<Inner>,
}

struct Inner {
    http: reqwest::Client,
    online: bool,
    kev: tokio::sync::Mutex<Option<KevCache>>,
    scanning: Mutex<HashSet<AgentId>>,
    index: RwLock<HostIndex>,
}

/// What detection needs to know about each host, by lower-case host name.
#[derive(Default)]
pub struct HostIndex {
    hosts: HashMap<String, HostSummary>,
    /// Host address -> lower-case host name.
    addresses: HashMap<String, String>,
}

struct HostSummary {
    hostname: String,
    cves: HashSet<String>,
    kev: Vec<String>,
    /// Highest CVSS per package.
    max_cvss: HashMap<String, f32>,
}

impl HostIndex {
    /// Lower-case host name for a name or an address the index knows.
    pub fn host_for(&self, name_or_ip: &str) -> Option<String> {
        let low = name_or_ip.to_ascii_lowercase();
        if self.hosts.contains_key(&low) { Some(low) } else { self.addresses.get(name_or_ip).cloned() }
    }
}

impl Vulns {
    pub fn new() -> Self {
        let online = !matches!(std::env::var("VIGIL_VULN_ONLINE").as_deref(), Ok("0" | "false" | "off"));
        if !online {
            warn!("VIGIL_VULN_ONLINE is off: package inventories are kept but not looked up");
        }
        Self {
            inner: Arc::new(Inner {
                http: vigil_vuln::http(),
                online,
                kev: tokio::sync::Mutex::new(None),
                scanning: Mutex::new(HashSet::new()),
                index: RwLock::new(HostIndex::default()),
            }),
        }
    }

    pub fn online(&self) -> bool {
        self.inner.online
    }

    pub fn index(&self) -> std::sync::RwLockReadGuard<'_, HostIndex> {
        self.inner.index.read().expect("vuln index lock poisoned")
    }

    /// Builds the index from storage, then every hour looks up the hosts
    /// whose last lookup is a day old (or that never had one).
    pub fn spawn(&self, store: Store) {
        let me = self.clone();
        tokio::spawn(async move {
            if let Err(e) = me.rebuild_index(&store).await {
                error!(error = %e, "building the vulnerability index failed");
            }
            let mut tick = tokio::time::interval(RESCAN_CHECK);
            loop {
                tick.tick().await;
                me.rescan_due(&store).await;
            }
        });
    }

    async fn rescan_due(&self, store: &Store) {
        if !self.inner.online {
            return;
        }
        let hosts = match store.inventories().await {
            Ok(h) => h,
            Err(e) => return error!(error = %e, "listing inventories failed"),
        };
        let now = Timestamp::now();
        for h in hosts.into_iter().filter(|h| h.ecosystem.is_some()) {
            let due = h
                .scanned_at
                .as_deref()
                .and_then(|t| t.parse::<Timestamp>().ok())
                .is_none_or(|t| now.duration_since(t).as_secs() >= RESCAN_AFTER_SECS);
            if due && let Ok(id) = h.agent_id.parse() {
                info!(host = %h.hostname, "daily vulnerability lookup");
                self.scan(store, AgentId(id)).await;
            }
        }
    }

    pub async fn rescan_all(&self, store: &Store) {
        match store.inventories().await {
            Ok(hosts) => {
                for h in hosts {
                    if let Ok(id) = h.agent_id.parse() {
                        self.scan(store, AgentId(id)).await;
                    }
                }
            }
            Err(e) => error!(error = %e, "listing inventories failed"),
        }
    }

    /// Looks one host up and stores the outcome. Overlapping calls for the
    /// same host are dropped.
    pub async fn scan(&self, store: &Store, agent: AgentId) {
        if !self.inner.scanning.lock().expect("scan set poisoned").insert(agent) {
            return;
        }
        let result = self.scan_inner(store, agent).await;
        self.inner.scanning.lock().expect("scan set poisoned").remove(&agent);
        let now = Timestamp::now();
        let err = match &result {
            Ok(n) => {
                info!(%agent, vulnerabilities = n, "vulnerability lookup done");
                None
            }
            Err(e) => {
                warn!(%agent, error = %e, "vulnerability lookup failed");
                Some(e.as_str())
            }
        };
        if let Err(e) = store.scan_finished(agent, now, err).await {
            error!(error = %e, "saving scan state failed");
        }
        if let Err(e) = self.rebuild_index(store).await {
            error!(error = %e, "rebuilding the vulnerability index failed");
        }
    }

    async fn scan_inner(&self, store: &Store, agent: AgentId) -> Result<usize, String> {
        let db = |e: vigil_store::StoreError| e.to_string();
        let inv = store.inventory(agent).await.map_err(db)?.ok_or("인벤토리 없음")?;
        let eco = inv.ecosystem.clone().ok_or_else(|| format!("지원하지 않는 OS ({} {})", inv.os_id, inv.os_version))?;
        if !self.inner.online {
            return Err("온라인 조회 꺼짐 (VIGIL_VULN_ONLINE)".into());
        }
        let http = &self.inner.http;
        let packages: Vec<_> = store.host_packages(agent).await.map_err(db)?.into_iter().filter(|p| !ecosystem::skipped(&p.name)).collect();
        let found = osv::query(http, &eco, &packages).await.map_err(|e| e.to_string())?;

        // Advisory details: fetched when not cached or changed on OSV since.
        let mut hits: Vec<(String, Option<String>)> = found.iter().flatten().map(|h| (h.id.clone(), h.modified.clone())).collect();
        hits.sort();
        hits.dedup_by(|a, b| a.0 == b.0);
        let all: Vec<String> = hits.iter().map(|h| h.0.clone()).collect();
        let now = Timestamp::now();
        let current = store.current_advisories(&hits).await.map_err(db)?;
        let missing: Vec<String> = all.iter().filter(|id| !current.contains(*id)).cloned().collect();
        if !missing.is_empty() {
            info!(%agent, fetch = missing.len(), cached = current.len(), "fetching new or changed advisories");
        }
        for chunk in missing.chunks(FETCH_PARALLEL) {
            let mut set = JoinSet::new();
            for id in chunk {
                let (http, id) = (http.clone(), id.clone());
                set.spawn(async move { osv::advisory(&http, &id).await });
            }
            while let Some(r) = set.join_next().await {
                match r {
                    Ok(Ok(a)) => store.save_advisory(&to_row(a), now).await.map_err(db)?,
                    Ok(Err(e)) => warn!(error = %e, "advisory fetch failed; skipped this round"),
                    Err(e) => warn!(error = %e, "advisory task failed"),
                }
            }
        }

        // What the host has now: (package, advisory, version, fixed version).
        let fixes = store.advisory_fixes(&all).await.map_err(db)?;
        let mut rows = Vec::new();
        let mut cves = HashSet::new();
        for (p, hits) in packages.iter().zip(&found) {
            for Hit { id, .. } in hits {
                let Some((cve, fixed)) = fixes.get(id) else { continue };
                let fixed = fixed.iter().find(|(name, _)| name == &p.name).map(|(_, v)| v.clone());
                rows.push((p.name.clone(), id.clone(), p.version.clone(), fixed));
                cves.extend(cve.clone());
            }
        }
        store.replace_host_vulns(agent, &rows, now).await.map_err(db)?;
        self.refresh_intel(store, cves.into_iter().collect(), now).await;
        Ok(rows.len())
    }

    /// KEV flags and EPSS scores for `cves` not refreshed within a day.
    async fn refresh_intel(&self, store: &Store, cves: Vec<String>, now: Timestamp) {
        let since = now - jiff::SignedDuration::from_secs(INTEL_TTL_SECS);
        let fresh = match store.fresh_intel(&cves, since).await {
            Ok(f) => f,
            Err(e) => return error!(error = %e, "reading CVE intel failed"),
        };
        let stale: Vec<String> = cves.into_iter().filter(|c| !fresh.contains(c)).collect();
        if stale.is_empty() {
            return;
        }
        let kev = self.kev(now).await;
        let epss = intel::epss(&self.inner.http, &stale).await.unwrap_or_else(|e| {
            warn!(error = %e, "EPSS lookup failed; scores stay empty this round");
            HashMap::new()
        });
        let rows: Vec<CveIntel> = stale
            .into_iter()
            .map(|cve| {
                let k = kev.get(&cve);
                let e = epss.get(&cve);
                CveIntel {
                    kev: k.is_some(),
                    kev_added: k.map(|k| k.date_added.clone()),
                    ransomware: k.is_some_and(|k| k.ransomware),
                    epss: e.map(|e| e.0),
                    epss_percentile: e.map(|e| e.1),
                    cve,
                }
            })
            .collect();
        if let Err(e) = store.save_intel(&rows, now).await {
            error!(error = %e, "saving CVE intel failed");
        }
    }

    /// The KEV catalogue, downloaded at most once a day. Empty if the
    /// download fails and nothing is cached.
    async fn kev(&self, now: Timestamp) -> Arc<HashMap<String, Kev>> {
        let mut cache = self.inner.kev.lock().await;
        if let Some((at, map)) = cache.as_ref()
            && now.duration_since(*at).as_secs() < INTEL_TTL_SECS
        {
            return map.clone();
        }
        match intel::kev(&self.inner.http).await {
            Ok(map) => {
                info!(entries = map.len(), "CISA KEV catalogue loaded");
                let map = Arc::new(map);
                *cache = Some((now, map.clone()));
                map
            }
            Err(e) => {
                warn!(error = %e, "CISA KEV download failed");
                cache.as_ref().map(|c| c.1.clone()).unwrap_or_default()
            }
        }
    }

    pub async fn rebuild_index(&self, store: &Store) -> Result<(), vigil_store::StoreError> {
        let mut idx = HostIndex::default();
        for h in store.inventories().await? {
            let key = h.hostname.to_ascii_lowercase();
            for a in &h.addresses {
                idx.addresses.insert(a.clone(), key.clone());
            }
            idx.hosts.insert(
                key,
                HostSummary { hostname: h.hostname, cves: HashSet::new(), kev: Vec::new(), max_cvss: HashMap::new() },
            );
        }
        for v in store.host_vulns(None).await? {
            let Some(s) = idx.hosts.get_mut(&v.hostname.to_ascii_lowercase()) else { continue };
            if let Some(c) = &v.cve {
                s.cves.insert(c.clone());
                if v.kev && !s.kev.contains(c) {
                    s.kev.push(c.clone());
                }
            }
            if let Some(score) = v.cvss {
                let m = s.max_cvss.entry(v.package.clone()).or_insert(0.0);
                *m = m.max(score);
            }
        }
        *self.inner.index.write().expect("vuln index lock poisoned") = idx;
        Ok(())
    }

    /// Risk points (out of 10) the vulnerabilities of the hosts an alert
    /// touches add to its event, with the reason in Korean.
    pub fn risk_for(&self, alert: &Alert, host: &str, destination: Option<&str>) -> Option<(u8, String)> {
        let idx = self.index();
        let mut hosts: Vec<String> = idx.host_for(host).into_iter().collect();
        if let Some(h) = destination.and_then(|d| idx.host_for(d))
            && !hosts.contains(&h)
        {
            hosts.push(h);
        }
        let text = format!("{} {}", alert.rule.id.0, alert.rule.title);
        let cves = link::cves_in(&text);
        let packages = link::service_packages(&alert.rule.id.0, &alert.rule.title);
        let mut best: Option<(u8, String)> = None;
        let mut offer = |pts: u8, why: String| {
            if best.as_ref().is_none_or(|b| pts > b.0) {
                best = Some((pts, why));
            }
        };
        for h in &hosts {
            let s = &idx.hosts[h];
            for c in cves.iter().filter(|c| s.cves.contains(*c)) {
                offer(link::points::CVE_MATCH, format!("알림이 노린 {c}가 {}에 패치되지 않음", s.hostname));
            }
            if let Some(k) = s.kev.first() {
                let more = if s.kev.len() > 1 { format!(" 외 {}건", s.kev.len() - 1) } else { String::new() };
                offer(link::points::KEV_ON_HOST, format!("{}에 실제 악용 중(KEV)인 취약점 {k}{more}", s.hostname));
            }
            for p in packages {
                if let Some(score) = s.max_cvss.get(*p).filter(|v| **v >= 9.0) {
                    offer(link::points::CRITICAL_IN_SERVICE, format!("공격받은 서비스 {p}에 CVSS {score:.1} 취약점 ({})", s.hostname));
                }
            }
        }
        best
    }
}

fn to_row(a: osv::Advisory) -> NewAdvisory {
    NewAdvisory {
        id: a.id,
        cve: a.cve,
        summary: a.summary,
        priority: a.priority,
        cvss: a.cvss,
        cvss_vector: a.cvss_vector,
        published: a.published,
        modified: a.modified,
        fixed: a.fixed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vigil_common::alert::{Enrichment, RuleKind, RuleLevel, RuleRef};
    use vigil_common::ids::{AlertId, RuleId};

    fn alert(rule: &str, title: &str) -> Alert {
        let ts = Timestamp::from_second(1_800_000_000).unwrap();
        Alert {
            id: AlertId::new(),
            rule: RuleRef { id: RuleId(rule.into()), title: title.into(), level: RuleLevel::High, kind: RuleKind::Single, techniques: vec![] },
            detected_at: ts,
            first_seen: ts,
            last_seen: ts,
            log_ids: vec![],
            entities: vec![],
            group_key: "k".into(),
            enrichment: Enrichment::default(),
        }
    }

    #[test]
    fn risk_points_from_host_vulnerabilities() {
        let v = Vulns::new();
        {
            let mut idx = v.inner.index.write().unwrap();
            idx.addresses.insert("198.51.100.128".into(), "web-01".into());
            idx.hosts.insert(
                "web-01".into(),
                HostSummary {
                    hostname: "web-01".into(),
                    cves: ["CVE-2024-6387".to_owned(), "CVE-2023-1".to_owned()].into(),
                    kev: vec!["CVE-2023-1".into()],
                    max_cvss: [("openssh".to_owned(), 9.8)].into(),
                },
            );
        }
        // The alert names a CVE the host has: full points, found via the destination address.
        let (pts, why) = v.risk_for(&alert("suricata-1", "ET EXPLOIT regreSSHion (CVE-2024-6387)"), "sensor", Some("198.51.100.128")).unwrap();
        assert_eq!(pts, link::points::CVE_MATCH);
        assert!(why.contains("CVE-2024-6387"));
        // No CVE in the alert: the KEV on the host still counts.
        assert_eq!(v.risk_for(&alert("vigil-ssh-brute-force", "SSH brute force"), "WEB-01", None).unwrap().0, link::points::KEV_ON_HOST);
        // Unknown host: nothing.
        assert!(v.risk_for(&alert("vigil-ssh-brute-force", "SSH brute force"), "other", None).is_none());
    }
}
