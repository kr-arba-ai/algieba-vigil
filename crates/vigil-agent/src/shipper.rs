//! Batches raw logs and sends them to the server as gzip NDJSON
//! (`POST /api/v1/ingest`). Anything that cannot be sent goes to the spool
//! and is retried in order.

use std::io::Write;
use std::time::Duration;

use anyhow::{Context, Result};
use flate2::Compression;
use flate2::write::GzEncoder;
use reqwest::StatusCode;
use tokio::sync::mpsc;
use tracing::{debug, info, warn};
use vigil_common::ids::AgentId;
use vigil_common::raw::RawLog;

use crate::config::AgentConfig;
use crate::spool::Spool;

pub struct Shipper {
    client: reqwest::Client,
    ingest_url: String,
    agent_id: AgentId,
    max_lines: usize,
    max_wait: Duration,
    retry: Duration,
    spool: Spool,
}

enum SendError {
    /// Network trouble or server overloaded: keep and retry.
    Retry(String),
    /// Server says the batch itself is bad: retrying will not help.
    Rejected(String),
}

impl Shipper {
    pub fn new(cfg: &AgentConfig, agent_id: AgentId) -> Result<Self> {
        Ok(Self {
            client: http_client(cfg)?,
            ingest_url: format!("{}/api/v1/ingest", cfg.server.url.trim_end_matches('/')),
            agent_id,
            max_lines: cfg.batch.max_lines,
            max_wait: Duration::from_millis(cfg.batch.max_wait_ms),
            retry: Duration::from_secs(cfg.spool.retry_secs.max(1)),
            spool: Spool::new(cfg.spool_dir(), cfg.spool.max_mb)?,
        })
    }

    /// Runs until the channel closes, then flushes what is left.
    pub async fn run(self, mut rx: mpsc::Receiver<RawLog>) {
        let mut retry_tick = tokio::time::interval(self.retry);
        loop {
            tokio::select! {
                first = rx.recv() => {
                    let Some(first) = first else { break };
                    let batch = self.collect(first, &mut rx).await;
                    self.ship(batch).await;
                }
                _ = retry_tick.tick() => self.drain_spool().await,
            }
        }
        info!("input closed, final spool drain");
        self.drain_spool().await;
    }

    async fn collect(&self, first: RawLog, rx: &mut mpsc::Receiver<RawLog>) -> Vec<RawLog> {
        let mut batch = vec![first];
        let deadline = tokio::time::Instant::now() + self.max_wait;
        while batch.len() < self.max_lines {
            match tokio::time::timeout_at(deadline, rx.recv()).await {
                Ok(Some(line)) => batch.push(line),
                // Channel closed or time is up: send what we have.
                Ok(None) | Err(_) => break,
            }
        }
        batch
    }

    async fn ship(&self, batch: Vec<RawLog>) {
        let count = batch.len();
        let body = match encode(&batch) {
            Ok(b) => b,
            Err(e) => {
                warn!(error = %e, "could not encode batch, dropping {count} lines");
                return;
            }
        };
        // Keep order: while older batches wait in the spool, new ones queue behind them.
        let spool_empty = self.spool.list().await.map(|l| l.is_empty()).unwrap_or(false);
        if spool_empty {
            match self.send(body.clone()).await {
                Ok(()) => {
                    debug!(count, "batch sent");
                    return;
                }
                Err(SendError::Rejected(why)) => warn!(%why, count, "server rejected batch, spooling for inspection"),
                Err(SendError::Retry(why)) => warn!(%why, count, "server unreachable, spooling batch"),
            }
        }
        if let Err(e) = self.spool.push(&body).await {
            warn!(error = %e, count, "spool write failed, lines lost");
        }
    }

    async fn drain_spool(&self) {
        let Ok(files) = self.spool.list().await else { return };
        if files.is_empty() {
            return;
        }
        info!(pending = files.len(), "retrying spooled batches");
        for path in files {
            let Ok(body) = tokio::fs::read(&path).await else { continue };
            match self.send(body).await {
                Ok(()) => {
                    let _ = tokio::fs::remove_file(&path).await;
                }
                Err(SendError::Rejected(why)) => {
                    warn!(%why, file = %path.display(), "spooled batch rejected, moving aside");
                    let _ = self.spool.reject(&path).await;
                }
                Err(SendError::Retry(_)) => return, // still down; try again next tick
            }
        }
    }

    async fn send(&self, body: Vec<u8>) -> Result<(), SendError> {
        let resp = self
            .client
            .post(&self.ingest_url)
            .header("content-type", "application/x-ndjson")
            .header("content-encoding", "gzip")
            .header("x-vigil-agent-id", self.agent_id.to_string())
            .body(body)
            .send()
            .await
            .map_err(|e| SendError::Retry(e.to_string()))?;
        let status = resp.status();
        if status.is_success() {
            Ok(())
        } else if status == StatusCode::TOO_MANY_REQUESTS || status.is_server_error() {
            Err(SendError::Retry(status.to_string()))
        } else {
            let text = resp.text().await.unwrap_or_default();
            Err(SendError::Rejected(format!("{status}: {}", text.chars().take(200).collect::<String>())))
        }
    }
}

/// HTTP client with the server CA and client certificate from the config.
/// Shared by the shipper and the heartbeat.
pub fn http_client(cfg: &AgentConfig) -> Result<reqwest::Client> {
    let mut builder = reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .user_agent(concat!("vigil-agent/", env!("CARGO_PKG_VERSION")));
    if let Some(ca) = &cfg.server.ca_cert {
        let pem = std::fs::read(ca).with_context(|| format!("reading {}", ca.display()))?;
        builder = builder.add_root_certificate(reqwest::Certificate::from_pem(&pem)?);
    }
    if let (Some(cert), Some(key)) = (&cfg.server.client_cert, &cfg.server.client_key) {
        let mut pem = std::fs::read(cert).with_context(|| format!("reading {}", cert.display()))?;
        pem.extend(std::fs::read(key).with_context(|| format!("reading {}", key.display()))?);
        builder = builder.identity(reqwest::Identity::from_pem(&pem)?);
    }
    Ok(builder.build()?)
}

fn encode(batch: &[RawLog]) -> Result<Vec<u8>> {
    let mut gz = GzEncoder::new(Vec::new(), Compression::fast());
    for line in batch {
        serde_json::to_writer(&mut gz, line)?;
        gz.write_all(b"\n")?;
    }
    Ok(gz.finish()?)
}
