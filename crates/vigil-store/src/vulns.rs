//! 취약점 tables in PostgreSQL: `host_inventory`, `host_packages`,
//! `advisories` (OSV cache), `host_vulns`, `cve_intel`.

use std::collections::{HashMap, HashSet};

use serde::Serialize;
use sqlx::Row;
use vigil_common::Timestamp;
use vigil_common::ids::AgentId;
use vigil_common::inventory::{Inventory, Package};

use crate::{Result, Store, ts_text};

/// A host that reported its packages, and how its last lookup went.
#[derive(Debug, Clone, Serialize)]
pub struct HostInventory {
    pub agent_id: String,
    pub hostname: String,
    pub os_id: String,
    pub os_version: String,
    pub ecosystem: Option<String>,
    pub addresses: Vec<String>,
    pub package_count: i32,
    pub collected_at: String,
    pub scanned_at: Option<String>,
    pub scan_error: Option<String>,
}

/// An OSV advisory as cached.
#[derive(Debug, Clone)]
pub struct NewAdvisory {
    pub id: String,
    pub cve: Option<String>,
    pub summary: String,
    pub priority: Option<String>,
    pub cvss: Option<f32>,
    pub cvss_vector: Option<String>,
    pub published: Option<String>,
    pub modified: Option<String>,
    pub fixed: Vec<(String, String)>,
}

/// One vulnerable package on one host, with everything the screens show.
#[derive(Debug, Clone, Serialize)]
pub struct HostVuln {
    pub agent_id: String,
    pub hostname: String,
    pub package: String,
    pub version: String,
    pub fixed_version: Option<String>,
    pub advisory_id: String,
    pub cve: Option<String>,
    pub summary: String,
    pub priority: Option<String>,
    pub cvss: Option<f32>,
    pub kev: bool,
    pub ransomware: bool,
    pub epss: Option<f32>,
    pub epss_percentile: Option<f32>,
    pub published: Option<String>,
    pub first_seen: String,
}

/// KEV and EPSS for one CVE.
#[derive(Debug, Clone, Default)]
pub struct CveIntel {
    pub cve: String,
    pub kev: bool,
    pub kev_added: Option<String>,
    pub ransomware: bool,
    pub epss: Option<f32>,
    pub epss_percentile: Option<f32>,
}

macro_rules! inventory_cols {
    () => {
        "agent_id::text AS agent_id, hostname, os_id, os_version, ecosystem, addresses, package_count,
         to_json(collected_at)#>>'{}' AS collected_at, to_json(scanned_at)#>>'{}' AS scanned_at, scan_error"
    };
}

fn inventory_row(r: &sqlx::postgres::PgRow) -> Result<HostInventory> {
    Ok(HostInventory {
        agent_id: r.try_get("agent_id")?,
        hostname: r.try_get("hostname")?,
        os_id: r.try_get("os_id")?,
        os_version: r.try_get("os_version")?,
        ecosystem: r.try_get("ecosystem")?,
        addresses: r.try_get("addresses")?,
        package_count: r.try_get("package_count")?,
        collected_at: r.try_get("collected_at")?,
        scanned_at: r.try_get("scanned_at")?,
        scan_error: r.try_get("scan_error")?,
    })
}

impl Store {
    /// Stores a report: the host row and its full package list.
    pub async fn save_inventory(&self, inv: &Inventory, ecosystem: Option<&str>, at: Timestamp) -> Result<()> {
        let mut tx = self.pg.begin().await?;
        sqlx::query(
            "INSERT INTO host_inventory (agent_id, hostname, os_id, os_version, ecosystem, addresses, package_count, collected_at, received_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8::timestamptz, $9::timestamptz)
             ON CONFLICT (agent_id) DO UPDATE SET
               hostname = EXCLUDED.hostname, os_id = EXCLUDED.os_id, os_version = EXCLUDED.os_version,
               ecosystem = EXCLUDED.ecosystem, addresses = EXCLUDED.addresses, package_count = EXCLUDED.package_count,
               collected_at = EXCLUDED.collected_at, received_at = EXCLUDED.received_at",
        )
        .bind(inv.agent_id.0)
        .bind(&inv.hostname)
        .bind(&inv.os_id)
        .bind(&inv.os_version)
        .bind(ecosystem)
        .bind(&inv.addresses)
        .bind(inv.packages.len() as i32)
        .bind(ts_text(inv.collected_at))
        .bind(ts_text(at))
        .execute(&mut *tx)
        .await?;
        sqlx::query("DELETE FROM host_packages WHERE agent_id = $1").bind(inv.agent_id.0).execute(&mut *tx).await?;
        let names: Vec<&str> = inv.packages.iter().map(|p| p.name.as_str()).collect();
        let versions: Vec<&str> = inv.packages.iter().map(|p| p.version.as_str()).collect();
        sqlx::query(
            "INSERT INTO host_packages (agent_id, name, version)
             SELECT $1, n, v FROM UNNEST($2::text[], $3::text[]) AS t(n, v)
             ON CONFLICT DO NOTHING",
        )
        .bind(inv.agent_id.0)
        .bind(&names)
        .bind(&versions)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }

    pub async fn inventories(&self) -> Result<Vec<HostInventory>> {
        sqlx::query(concat!("SELECT ", inventory_cols!(), " FROM host_inventory ORDER BY hostname"))
            .fetch_all(&self.pg).await?.iter().map(inventory_row).collect()
    }

    pub async fn inventory(&self, agent: AgentId) -> Result<Option<HostInventory>> {
        sqlx::query(concat!("SELECT ", inventory_cols!(), " FROM host_inventory WHERE agent_id = $1"))
            .bind(agent.0).fetch_optional(&self.pg).await?.as_ref().map(inventory_row).transpose()
    }

    pub async fn host_packages(&self, agent: AgentId) -> Result<Vec<Package>> {
        let rows = sqlx::query("SELECT name, version FROM host_packages WHERE agent_id = $1 ORDER BY name")
            .bind(agent.0)
            .fetch_all(&self.pg)
            .await?;
        rows.iter().map(|r| Ok(Package { name: r.try_get("name")?, version: r.try_get("version")? })).collect()
    }

    pub async fn scan_finished(&self, agent: AgentId, at: Timestamp, error: Option<&str>) -> Result<()> {
        sqlx::query("UPDATE host_inventory SET scanned_at = $2::timestamptz, scan_error = $3 WHERE agent_id = $1")
            .bind(agent.0)
            .bind(ts_text(at))
            .bind(error)
            .execute(&self.pg)
            .await?;
        Ok(())
    }

    /// Of `hits` (`advisory id, modified time OSV reports now`), those whose
    /// cached copy is at least that new. Without a reported time, any cached
    /// copy counts.
    pub async fn current_advisories(&self, hits: &[(String, Option<String>)]) -> Result<HashSet<String>> {
        let ids: Vec<&str> = hits.iter().map(|h| h.0.as_str()).collect();
        let modified: Vec<Option<&str>> = hits.iter().map(|h| h.1.as_deref()).collect();
        let rows = sqlx::query(
            "SELECT a.id FROM advisories a
             JOIN UNNEST($1::text[], $2::text[]) AS t(id, m) ON a.id = t.id
             WHERE t.m IS NULL OR a.modified::timestamptz >= t.m::timestamptz",
        )
        .bind(&ids)
        .bind(&modified)
        .fetch_all(&self.pg)
        .await?;
        rows.iter().map(|r| Ok(r.try_get("id")?)).collect()
    }

    pub async fn save_advisory(&self, a: &NewAdvisory, at: Timestamp) -> Result<()> {
        sqlx::query(
            "INSERT INTO advisories (id, cve, summary, priority, cvss, cvss_vector, published, modified, fixed, fetched_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10::timestamptz)
             ON CONFLICT (id) DO UPDATE SET
               cve = EXCLUDED.cve, summary = EXCLUDED.summary, priority = EXCLUDED.priority, cvss = EXCLUDED.cvss,
               cvss_vector = EXCLUDED.cvss_vector, published = EXCLUDED.published, modified = EXCLUDED.modified,
               fixed = EXCLUDED.fixed, fetched_at = EXCLUDED.fetched_at",
        )
        .bind(&a.id)
        .bind(&a.cve)
        .bind(&a.summary)
        .bind(&a.priority)
        .bind(a.cvss)
        .bind(&a.cvss_vector)
        .bind(&a.published)
        .bind(&a.modified)
        .bind(sqlx::types::Json(&a.fixed))
        .bind(ts_text(at))
        .execute(&self.pg)
        .await?;
        Ok(())
    }

    /// `id -> (cve, fixed versions)` for cached advisories among `ids`.
    pub async fn advisory_fixes(&self, ids: &[String]) -> Result<HashMap<String, (Option<String>, Vec<(String, String)>)>> {
        let rows = sqlx::query("SELECT id, cve, fixed FROM advisories WHERE id = ANY($1)").bind(ids).fetch_all(&self.pg).await?;
        rows.iter()
            .map(|r| {
                let fixed: sqlx::types::Json<Vec<(String, String)>> = r.try_get("fixed")?;
                Ok((r.try_get("id")?, (r.try_get("cve")?, fixed.0)))
            })
            .collect()
    }

    /// Makes `rows` (`package, advisory id, version, fixed version`) the
    /// host's current set; keeps `first_seen` of rows already known.
    pub async fn replace_host_vulns(&self, agent: AgentId, rows: &[(String, String, String, Option<String>)], at: Timestamp) -> Result<()> {
        let pkgs: Vec<&str> = rows.iter().map(|r| r.0.as_str()).collect();
        let ids: Vec<&str> = rows.iter().map(|r| r.1.as_str()).collect();
        let vers: Vec<&str> = rows.iter().map(|r| r.2.as_str()).collect();
        let fixes: Vec<Option<&str>> = rows.iter().map(|r| r.3.as_deref()).collect();
        let mut tx = self.pg.begin().await?;
        sqlx::query(
            "INSERT INTO host_vulns (agent_id, package, advisory_id, version, fixed_version, first_seen, last_seen)
             SELECT $1, p, a, v, f, $6::timestamptz, $6::timestamptz
             FROM UNNEST($2::text[], $3::text[], $4::text[], $5::text[]) AS t(p, a, v, f)
             ON CONFLICT (agent_id, package, advisory_id) DO UPDATE SET
               version = EXCLUDED.version, fixed_version = EXCLUDED.fixed_version, last_seen = EXCLUDED.last_seen",
        )
        .bind(agent.0)
        .bind(&pkgs)
        .bind(&ids)
        .bind(&vers)
        .bind(&fixes)
        .bind(ts_text(at))
        .execute(&mut *tx)
        .await?;
        sqlx::query("DELETE FROM host_vulns WHERE agent_id = $1 AND last_seen < $2::timestamptz")
            .bind(agent.0)
            .bind(ts_text(at))
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(())
    }

    /// Of `cves`, those whose intel was refreshed since `since`.
    pub async fn fresh_intel(&self, cves: &[String], since: Timestamp) -> Result<HashSet<String>> {
        let rows = sqlx::query("SELECT cve FROM cve_intel WHERE cve = ANY($1) AND updated_at >= $2::timestamptz")
            .bind(cves)
            .bind(ts_text(since))
            .fetch_all(&self.pg)
            .await?;
        rows.iter().map(|r| Ok(r.try_get("cve")?)).collect()
    }

    pub async fn save_intel(&self, rows: &[CveIntel], at: Timestamp) -> Result<()> {
        for i in rows {
            sqlx::query(
                "INSERT INTO cve_intel (cve, kev, kev_added, ransomware, epss, epss_percentile, updated_at)
                 VALUES ($1, $2, $3, $4, $5, $6, $7::timestamptz)
                 ON CONFLICT (cve) DO UPDATE SET
                   kev = EXCLUDED.kev, kev_added = EXCLUDED.kev_added, ransomware = EXCLUDED.ransomware,
                   epss = EXCLUDED.epss, epss_percentile = EXCLUDED.epss_percentile, updated_at = EXCLUDED.updated_at",
            )
            .bind(&i.cve)
            .bind(i.kev)
            .bind(&i.kev_added)
            .bind(i.ransomware)
            .bind(i.epss)
            .bind(i.epss_percentile)
            .bind(ts_text(at))
            .execute(&self.pg)
            .await?;
        }
        Ok(())
    }

    /// Current vulnerabilities, every host or one. Most severe first.
    pub async fn host_vulns(&self, agent: Option<AgentId>) -> Result<Vec<HostVuln>> {
        let rows = sqlx::query(
            "SELECT v.agent_id::text AS agent_id, h.hostname, v.package, v.version, v.fixed_version, v.advisory_id,
                    a.cve, a.summary, a.priority, a.cvss, a.published,
                    COALESCE(i.kev, false) AS kev, COALESCE(i.ransomware, false) AS ransomware, i.epss, i.epss_percentile,
                    to_json(v.first_seen)#>>'{}' AS first_seen
             FROM host_vulns v
             JOIN host_inventory h ON h.agent_id = v.agent_id
             JOIN advisories a ON a.id = v.advisory_id
             LEFT JOIN cve_intel i ON i.cve = a.cve
             WHERE ($1::uuid IS NULL OR v.agent_id = $1)
             ORDER BY COALESCE(i.kev, false) DESC, a.cvss DESC NULLS LAST, h.hostname, v.package",
        )
        .bind(agent.map(|a| a.0))
        .fetch_all(&self.pg)
        .await?;
        rows.iter()
            .map(|r| {
                Ok(HostVuln {
                    agent_id: r.try_get("agent_id")?,
                    hostname: r.try_get("hostname")?,
                    package: r.try_get("package")?,
                    version: r.try_get("version")?,
                    fixed_version: r.try_get("fixed_version")?,
                    advisory_id: r.try_get("advisory_id")?,
                    cve: r.try_get("cve")?,
                    summary: r.try_get("summary")?,
                    priority: r.try_get("priority")?,
                    cvss: r.try_get("cvss")?,
                    kev: r.try_get("kev")?,
                    ransomware: r.try_get("ransomware")?,
                    epss: r.try_get("epss")?,
                    epss_percentile: r.try_get("epss_percentile")?,
                    published: r.try_get("published")?,
                    first_seen: r.try_get("first_seen")?,
                })
            })
            .collect()
    }
}
