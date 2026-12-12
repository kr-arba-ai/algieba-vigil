//! 취약점 module: which known vulnerabilities the reported packages of a
//! host have, and how they bear on events.
//!
//! - [`osv`]: OSV.dev lookups (distribution advisories, so backported fixes
//!   count as fixed), one batch query per host plus cached details.
//! - [`intel`]: CISA KEV (exploited in the wild) and FIRST EPSS scores.
//! - [`cvss`]: CVSS v3 base score from a vector.
//! - [`ecosystem`]: OS -> OSV ecosystem, packages left out (kernel).
//! - [`link`]: CVE ids in alert text, attacked service -> packages, the risk
//!   points a host's vulnerabilities add to an event.
//!
//! Network access goes only to api.osv.dev, api.first.org and cisa.gov, and
//! only package names and versions are sent.

pub mod cvss;
pub mod ecosystem;
pub mod intel;
pub mod link;
pub mod osv;

/// One HTTP client for all lookups.
pub fn http() -> reqwest::Client {
    reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(60))
        .user_agent(concat!("vigil-vuln/", env!("CARGO_PKG_VERSION")))
        .build()
        .expect("static client config")
}

/// Lookup failure (network, HTTP status, unexpected JSON).
#[derive(Debug)]
pub struct Error(pub String);

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Error {}

pub type Result<T> = std::result::Result<T, Error>;

/// GET or POST and parse JSON, mapping every failure to [`Error`].
pub(crate) async fn json(req: reqwest::RequestBuilder, what: &str) -> Result<serde_json::Value> {
    let resp = req.send().await.map_err(|e| Error(format!("{what}: {e}")))?;
    let status = resp.status();
    let text = resp.text().await.map_err(|e| Error(format!("{what}: {e}")))?;
    if !status.is_success() {
        return Err(Error(format!("{what}: HTTP {status}")));
    }
    serde_json::from_str(&text).map_err(|e| Error(format!("{what}: {e}")))
}
