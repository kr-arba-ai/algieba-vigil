//! Package inventory for the 취약점 module: every 6 hours (first one 30 s
//! after start) the installed source packages go to
//! `POST /api/v1/agent/inventory`. Only dpkg hosts (Debian/Ubuntu) report;
//! on others the task ends quietly after the first try.

use std::time::Duration;

use anyhow::{Context, Result, bail};
use tokio::sync::watch;
use tracing::{debug, info, warn};
use vigil_common::Timestamp;
use vigil_common::ids::AgentId;
use vigil_common::inventory::{INTERVAL_SECS, Inventory, Package};

use crate::config::AgentConfig;

const FIRST_DELAY: Duration = Duration::from_secs(30);
const RETRY: Duration = Duration::from_secs(10 * 60);

pub struct Reporter {
    client: reqwest::Client,
    url: String,
    agent_id: AgentId,
    hostname: String,
}

impl Reporter {
    pub fn new(cfg: &AgentConfig, agent_id: AgentId, hostname: &str) -> Result<Self> {
        Ok(Self {
            client: crate::shipper::http_client(cfg)?,
            url: format!("{}/api/v1/agent/inventory", cfg.server.url.trim_end_matches('/')),
            agent_id,
            hostname: hostname.to_owned(),
        })
    }

    async fn send(&self) -> Result<usize> {
        let Some((os_id, os_version, packages)) = collect().await? else {
            bail!(Unsupported);
        };
        let n = packages.len();
        let body = Inventory {
            agent_id: self.agent_id,
            hostname: self.hostname.clone(),
            os_id,
            os_version,
            addresses: addresses().await,
            collected_at: Timestamp::now(),
            packages,
        };
        let status = self.client.post(&self.url).json(&body).send().await?.status();
        if !status.is_success() {
            bail!("server answered {status}");
        }
        Ok(n)
    }
}

/// No package manager this agent understands.
#[derive(Debug)]
struct Unsupported;

impl std::fmt::Display for Unsupported {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("no dpkg on this host")
    }
}

impl std::error::Error for Unsupported {}

pub async fn run(r: Reporter, mut stop: watch::Receiver<bool>) {
    let mut wait = FIRST_DELAY;
    loop {
        tokio::select! {
            _ = stop.changed() => return,
            _ = tokio::time::sleep(wait) => {}
        }
        match r.send().await {
            Ok(n) => {
                info!(packages = n, "inventory sent");
                wait = Duration::from_secs(INTERVAL_SECS);
            }
            Err(e) if e.is::<Unsupported>() => {
                debug!("no package inventory on this host");
                return;
            }
            Err(e) => {
                warn!(error = %e, "inventory failed; retrying in 10 minutes");
                wait = RETRY;
            }
        }
    }
}

/// `(os id, os version, packages)`, or `None` without dpkg.
async fn collect() -> Result<Option<(String, String, Vec<Package>)>> {
    if !cfg!(target_os = "linux") {
        return Ok(None);
    }
    let Ok(release) = tokio::fs::read_to_string("/etc/os-release").await else {
        return Ok(None);
    };
    let (os_id, os_version) = os_release(&release);
    let out = match tokio::process::Command::new("dpkg-query")
        .args(["-W", "-f=${db:Status-Abbrev}\t${source:Package}\t${source:Version}\n"])
        .output()
        .await
    {
        Ok(o) => o,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).context("running dpkg-query"),
    };
    if !out.status.success() {
        bail!("dpkg-query failed: {}", String::from_utf8_lossy(&out.stderr).trim());
    }
    Ok(Some((os_id, os_version, parse_dpkg(&String::from_utf8_lossy(&out.stdout)))))
}

fn os_release(text: &str) -> (String, String) {
    let get = |key: &str| {
        text.lines()
            .find_map(|l| l.strip_prefix(key)?.strip_prefix('='))
            .map(|v| v.trim().trim_matches('"').to_owned())
            .unwrap_or_default()
    };
    (get("ID"), get("VERSION_ID"))
}

/// Installed (`ii`) source packages, sorted, without duplicates.
fn parse_dpkg(text: &str) -> Vec<Package> {
    let mut v: Vec<Package> = text
        .lines()
        .filter_map(|l| {
            let mut f = l.split('\t');
            let status = f.next()?;
            let (name, version) = (f.next()?.trim(), f.next()?.trim());
            (status.starts_with("ii") && !name.is_empty() && !version.is_empty())
                .then(|| Package { name: name.to_owned(), version: version.to_owned() })
        })
        .collect();
    v.sort();
    v.dedup();
    v
}

/// `hostname -I`: every address but loopback. Empty if it fails.
async fn addresses() -> Vec<String> {
    match tokio::process::Command::new("hostname").arg("-I").output().await {
        Ok(o) if o.status.success() => String::from_utf8_lossy(&o.stdout).split_whitespace().map(str::to_owned).collect(),
        _ => Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_os_release_and_dpkg() {
        let (id, ver) = os_release("NAME=\"Ubuntu\"\nVERSION_ID=\"24.04\"\nID=ubuntu\nID_LIKE=debian\n");
        assert_eq!((id.as_str(), ver.as_str()), ("ubuntu", "24.04"));

        let pkgs = parse_dpkg(
            "ii \topenssh\t1:9.6p1-3ubuntu13.20\nii \topenssh\t1:9.6p1-3ubuntu13.20\nrc \told\t1.0\nii \tsudo\t1.9.15p5-3ubuntu5.24.04.4\n",
        );
        assert_eq!(pkgs.len(), 2);
        assert_eq!(pkgs[0], Package { name: "openssh".into(), version: "1:9.6p1-3ubuntu13.20".into() });
    }
}
