//! Exploitation signals for CVEs:
//! - CISA KEV: the catalogue of vulnerabilities exploited in the wild
//!   (one JSON file, about 2 MB, refreshed daily).
//! - FIRST EPSS: probability of exploitation in the next 30 days.

use std::collections::HashMap;

use serde_json::Value;

use crate::{Result, json as fetch};

const KEV_URL: &str = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
const EPSS_URL: &str = "https://api.first.org/data/v1/epss";
/// CVEs per EPSS request (keeps the URL short).
const EPSS_CHUNK: usize = 80;

#[derive(Debug, Clone, PartialEq)]
pub struct Kev {
    pub date_added: String,
    /// Used in ransomware campaigns ("Known").
    pub ransomware: bool,
}

/// The whole KEV catalogue, by CVE id.
pub async fn kev(http: &reqwest::Client) -> Result<HashMap<String, Kev>> {
    Ok(parse_kev(&fetch(http.get(KEV_URL), "CISA KEV").await?))
}

pub fn parse_kev(v: &Value) -> HashMap<String, Kev> {
    v["vulnerabilities"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|e| {
            Some((
                e["cveID"].as_str()?.to_owned(),
                Kev {
                    date_added: e["dateAdded"].as_str().unwrap_or_default().to_owned(),
                    ransomware: e["knownRansomwareCampaignUse"].as_str() == Some("Known"),
                },
            ))
        })
        .collect()
}

/// `(epss, percentile)` per CVE; CVEs EPSS does not know are missing.
pub async fn epss(http: &reqwest::Client, cves: &[String]) -> Result<HashMap<String, (f32, f32)>> {
    let mut out = HashMap::new();
    for chunk in cves.chunks(EPSS_CHUNK) {
        let url = format!("{EPSS_URL}?cve={}&limit={}", chunk.join(","), chunk.len());
        out.extend(parse_epss(&fetch(http.get(url), "FIRST EPSS").await?));
    }
    Ok(out)
}

pub fn parse_epss(v: &Value) -> HashMap<String, (f32, f32)> {
    let num = |x: &Value| x.as_str().and_then(|s| s.parse::<f32>().ok()).or(x.as_f64().map(|f| f as f32));
    v["data"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|e| Some((e["cve"].as_str()?.to_owned(), (num(&e["epss"])?, num(&e["percentile"])?))))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn parses_feeds() {
        let k = parse_kev(&json!({"vulnerabilities": [
            {"cveID": "CVE-2021-44228", "dateAdded": "2021-12-10", "knownRansomwareCampaignUse": "Known"},
            {"cveID": "CVE-2024-1", "dateAdded": "2024-01-01", "knownRansomwareCampaignUse": "Unknown"}
        ]}));
        assert!(k["CVE-2021-44228"].ransomware && !k["CVE-2024-1"].ransomware);
        let e = parse_epss(&json!({"data": [{"cve": "CVE-2021-44228", "epss": "0.999990000", "percentile": "1.000000000"}]}));
        assert_eq!(e["CVE-2021-44228"], (0.99999, 1.0));
    }
}
