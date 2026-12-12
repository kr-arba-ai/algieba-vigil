//! OSV.dev: `POST /v1/querybatch` returns advisory ids per package version,
//! `GET /v1/vulns/{id}` the advisory itself. Distribution ecosystems (e.g.
//! `Ubuntu:24.04:LTS`) know about backported fixes, so a patched
//! `1:9.6p1-3ubuntu13.20` is not reported for an upstream 9.6 bug.

use serde_json::{Value, json};
use vigil_common::inventory::Package;

use crate::{Result, cvss, json as fetch};

const BASE: &str = "https://api.osv.dev/v1";
/// OSV accepts at most 1000 queries per batch.
const BATCH: usize = 1000;
/// Follow-up pages per package (a page holds 1000 ids).
const MAX_PAGES: usize = 3;

/// One advisory a package version is affected by.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Hit {
    pub id: String,
    /// When OSV last changed the advisory (RFC 3339). A cached copy older
    /// than this is fetched again.
    pub modified: Option<String>,
}

/// Advisories for each package, in the order given. USN notices are left
/// out: they repeat the per-CVE advisories in bundles.
pub async fn query(http: &reqwest::Client, ecosystem: &str, packages: &[Package]) -> Result<Vec<Vec<Hit>>> {
    let mut out = Vec::with_capacity(packages.len());
    for chunk in packages.chunks(BATCH) {
        let queries: Vec<Value> = chunk.iter().map(|p| one(ecosystem, p, None)).collect();
        let v = fetch(http.post(format!("{BASE}/querybatch")).json(&json!({ "queries": queries })), "OSV querybatch").await?;
        let results = v["results"].as_array().cloned().unwrap_or_default();
        for (i, p) in chunk.iter().enumerate() {
            let r = results.get(i).cloned().unwrap_or(Value::Null);
            let mut ids = ids(&r);
            let mut token = r["next_page_token"].as_str().map(str::to_owned);
            let mut pages = 0;
            while let Some(t) = token.take().filter(|_| pages < MAX_PAGES) {
                pages += 1;
                let r = fetch(http.post(format!("{BASE}/query")).json(&one(ecosystem, p, Some(&t))), "OSV query").await?;
                ids.extend(self::ids(&r));
                token = r["next_page_token"].as_str().map(str::to_owned);
            }
            ids.sort();
            ids.dedup_by(|a, b| a.id == b.id);
            out.push(ids);
        }
    }
    Ok(out)
}

fn one(ecosystem: &str, p: &Package, page_token: Option<&str>) -> Value {
    let mut q = json!({ "package": { "name": p.name, "ecosystem": ecosystem }, "version": p.version });
    if let Some(t) = page_token {
        q["page_token"] = json!(t);
    }
    q
}

fn ids(r: &Value) -> Vec<Hit> {
    r["vulns"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|v| {
                    let id = v["id"].as_str().filter(|id| !id.starts_with("USN-"))?;
                    Some(Hit { id: id.to_owned(), modified: v["modified"].as_str().map(str::to_owned) })
                })
                .collect()
        })
        .unwrap_or_default()
}

/// What the screens need from one advisory.
#[derive(Debug, Clone, PartialEq)]
pub struct Advisory {
    pub id: String,
    /// `CVE-2024-6387`, when the advisory is about one CVE.
    pub cve: Option<String>,
    /// One line: `summary`, else the first sentence of `details`.
    pub summary: String,
    /// Distribution priority (`negligible`, `low`, `medium`, `high`, `critical`).
    pub priority: Option<String>,
    pub cvss_vector: Option<String>,
    pub cvss: Option<f32>,
    pub published: Option<String>,
    pub modified: Option<String>,
    /// `(source package, fixed version)` per affected package.
    pub fixed: Vec<(String, String)>,
}

impl Advisory {
    /// Fixed version for `package`, if the distribution has shipped one.
    pub fn fixed_in(&self, package: &str) -> Option<&str> {
        self.fixed.iter().find(|(p, _)| p == package).map(|(_, v)| v.as_str())
    }
}

pub async fn advisory(http: &reqwest::Client, id: &str) -> Result<Advisory> {
    let v = fetch(http.get(format!("{BASE}/vulns/{id}")), "OSV vuln").await?;
    Ok(parse(&v, id))
}

pub fn parse(v: &Value, id: &str) -> Advisory {
    let strs = |k: &str| -> Vec<String> {
        v[k].as_array().map(|a| a.iter().filter_map(|x| x.as_str().map(str::to_owned)).collect()).unwrap_or_default()
    };
    let cve = std::iter::once(id.trim_start_matches("UBUNTU-").trim_start_matches("DEBIAN-").to_owned())
        .chain(strs("upstream"))
        .chain(strs("aliases"))
        .find(|s| s.starts_with("CVE-"));

    let mut priority = None;
    let mut best: Option<(f32, String)> = None;
    for s in v["severity"].as_array().into_iter().flatten() {
        let score = s["score"].as_str().unwrap_or_default();
        match s["type"].as_str() {
            Some("Ubuntu") => priority = Some(score.to_owned()),
            Some("CVSS_V3") => {
                if let Some(n) = cvss::base_score(score)
                    && best.as_ref().is_none_or(|(b, _)| n > *b)
                {
                    best = Some((n, score.to_owned()));
                }
            }
            _ => {}
        }
    }

    let mut fixed = Vec::new();
    for a in v["affected"].as_array().into_iter().flatten() {
        let Some(pkg) = a["package"]["name"].as_str() else { continue };
        let last_fix = a["ranges"]
            .as_array()
            .into_iter()
            .flatten()
            .flat_map(|r| r["events"].as_array().into_iter().flatten())
            .filter_map(|e| e["fixed"].as_str())
            .next_back();
        if let Some(f) = last_fix {
            fixed.push((pkg.to_owned(), f.to_owned()));
        }
    }

    Advisory {
        id: id.to_owned(),
        cve,
        summary: one_line(v["summary"].as_str().or(v["details"].as_str()).unwrap_or_default()),
        priority,
        cvss: best.as_ref().map(|b| b.0),
        cvss_vector: best.map(|b| b.1),
        published: v["published"].as_str().map(str::to_owned),
        modified: v["modified"].as_str().map(str::to_owned),
        fixed,
    }
}

/// First sentence, at most 200 characters, without OpenSSL's
/// "Issue summary:" lead-in.
fn one_line(text: &str) -> String {
    let flat = text.split_whitespace().collect::<Vec<_>>().join(" ");
    let flat = flat.strip_prefix("Issue summary: ").map(str::to_owned).unwrap_or(flat);
    let end = flat.find(". ").map(|i| i + 1).unwrap_or(flat.len());
    let s = &flat[..end];
    if s.chars().count() > 200 { format!("{}…", s.chars().take(199).collect::<String>()) } else { s.to_owned() }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ubuntu_advisory() {
        let v = json!({
            "id": "UBUNTU-CVE-2024-39894",
            "details": "OpenSSH 9.5 through 9.7 before 9.8 sometimes allows timing attacks. Similarly, other timing attacks could occur.",
            "upstream": ["CVE-2024-39894"],
            "published": "2024-07-02T18:15:00Z",
            "severity": [
                {"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:H"},
                {"type": "Ubuntu", "score": "medium"}
            ],
            "affected": [{
                "package": {"name": "openssh", "ecosystem": "Ubuntu:24.04:LTS"},
                "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1:9.6p1-3ubuntu13.4"}]}]
            }]
        });
        let a = parse(&v, "UBUNTU-CVE-2024-39894");
        assert_eq!(a.cve.as_deref(), Some("CVE-2024-39894"));
        assert_eq!(a.summary, "OpenSSH 9.5 through 9.7 before 9.8 sometimes allows timing attacks.");
        assert_eq!(a.priority.as_deref(), Some("medium"));
        assert_eq!(a.cvss, Some(7.5));
        assert_eq!(a.fixed_in("openssh"), Some("1:9.6p1-3ubuntu13.4"));
        assert_eq!(a.fixed_in("sudo"), None);
        assert_eq!(
            ids(&json!({"vulns": [{"id": "USN-1"}, {"id": "UBUNTU-CVE-1", "modified": "2026-12-11T13:03:29.379042Z"}]})),
            vec![Hit { id: "UBUNTU-CVE-1".into(), modified: Some("2026-12-11T13:03:29.379042Z".into()) }]
        );
    }
}
