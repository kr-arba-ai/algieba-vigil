//! Sends a heartbeat (`POST /api/v1/heartbeat`) every minute, so the server
//! can tell "agent stopped" from "agent running, no new logs". A missed
//! heartbeat is not retried: the next one replaces it.

use anyhow::Result;
use tokio::sync::watch;
use tracing::{debug, info, warn};
use vigil_common::Timestamp;
use vigil_common::heartbeat::{Heartbeat, INTERVAL_SECS};
use vigil_common::ids::AgentId;

use crate::config::AgentConfig;
use crate::spool::Spool;

pub struct Beat {
    client: reqwest::Client,
    url: String,
    body: Heartbeat,
    spool: Spool,
}

impl Beat {
    pub fn new(cfg: &AgentConfig, agent_id: AgentId, hostname: &str) -> Result<Self> {
        let mut datasets: Vec<String> = cfg.sources.iter().map(|s| s.kind.dataset().to_owned()).collect();
        datasets.sort();
        datasets.dedup();
        Ok(Self {
            client: crate::shipper::http_client(cfg)?,
            url: format!("{}/api/v1/heartbeat", cfg.server.url.trim_end_matches('/')),
            body: Heartbeat {
                agent_id,
                hostname: hostname.to_owned(),
                version: env!("CARGO_PKG_VERSION").to_owned(),
                os: std::env::consts::OS.to_owned(),
                started_at: Timestamp::now(),
                datasets,
                spool_pending: 0,
                response: cfg.response.enabled,
            },
            spool: Spool::new(cfg.spool_dir(), cfg.spool.max_mb)?,
        })
    }
}

/// Beats until `stop` flips. Logs a failure once per outage, not every minute.
pub async fn run(mut beat: Beat, mut stop: watch::Receiver<bool>) {
    let mut tick = tokio::time::interval(std::time::Duration::from_secs(INTERVAL_SECS));
    let mut failing = false;
    loop {
        tokio::select! {
            _ = stop.changed() => return,
            _ = tick.tick() => {}
        }
        beat.body.spool_pending = beat.spool.list().await.map(|l| l.len() as u64).unwrap_or(0);
        let res = beat.client.post(&beat.url).json(&beat.body).send().await;
        match res.map(|r| r.status()) {
            Ok(s) if s.is_success() => {
                if failing {
                    info!("heartbeat delivered again");
                }
                failing = false;
                debug!("heartbeat sent");
            }
            other => {
                if !failing {
                    let why = match other {
                        Ok(s) => s.to_string(),
                        Err(e) => e.to_string(),
                    };
                    warn!(%why, "heartbeat failed; will keep trying every minute");
                }
                failing = true;
            }
        }
    }
}
