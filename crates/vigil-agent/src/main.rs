//! vigil-agent: follows log files (Linux) and event log channels (Windows)
//! on this host and ships them to vigil-server.
//!
//! Usage: `vigil-agent [--config <path>] [--service]`. Default config path:
//! `/etc/vigil/agent.toml` on Linux, `C:\ProgramData\Vigil\agent.toml` on Windows.
//! `--service` (Windows only) is what the installed Windows service runs:
//! it talks to the Service Control Manager and logs to `agent.log` next to
//! the config file.

mod config;
mod firewall;
mod heartbeat;
mod host;
mod inventory;
mod respond;
#[cfg(windows)]
mod service;
mod shipper;
mod spool;
mod state;
mod tail;
mod winlog;

use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use tokio::sync::{mpsc, watch};
use tracing::{error, info, warn};
use vigil_common::module::Source;

use crate::config::AgentConfig;
use crate::shipper::Shipper;
use crate::config::SourceConfig;
use crate::tail::FileTail;
use crate::winlog::WinEventLog;
use vigil_common::ids::AgentId;
use vigil_common::raw::SourceKind;

fn main() -> Result<()> {
    let args = Args::parse()?;
    if args.service {
        #[cfg(windows)]
        return service::run(args.config);
        #[cfg(not(windows))]
        bail!("--service is only for the Windows service");
    }
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?
        .block_on(run(args.config, shutdown_signal()))
}

/// Runs the agent until `shutdown` completes, then flushes and returns.
pub async fn run(config_path: PathBuf, shutdown: impl std::future::Future<Output = ()>) -> Result<()> {
    let cfg = AgentConfig::load(&config_path)?;
    std::fs::create_dir_all(&cfg.state_dir)
        .with_context(|| format!("creating state dir {}", cfg.state_dir.display()))?;
    let agent_id = state::agent_id(&cfg.state_dir)?;
    let hostname = cfg.hostname.clone().unwrap_or_else(host::hostname);
    if cfg.server.insecure_dev {
        warn!("insecure_dev is on: logs may travel without TLS");
    }
    info!(%agent_id, %hostname, server = %cfg.server.url, sources = cfg.sources.len(), "vigil-agent starting");

    let (tx, rx) = mpsc::channel(10_000);
    let (stop_tx, stop_rx) = watch::channel(false);

    let mut tails = Vec::new();
    for src in &cfg.sources {
        let mut tail = make_source(src, &cfg, agent_id, &hostname);
        let tx = tx.clone();
        let mut stop = stop_rx.clone();
        tails.push(tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = stop.changed() => break,
                    res = tail.next_batch() => match res {
                        Ok(lines) => {
                            for line in lines {
                                if tx.send(line).await.is_err() {
                                    return;
                                }
                            }
                        }
                        Err(e) => {
                            error!(error = %e, "source failed, retrying in 5s");
                            tokio::time::sleep(Duration::from_secs(5)).await;
                        }
                    },
                }
            }
        }));
    }
    drop(tx);

    let shipper = Shipper::new(&cfg, agent_id)?;
    let shipping = tokio::spawn(shipper.run(rx));
    let beating = tokio::spawn(heartbeat::run(heartbeat::Beat::new(&cfg, agent_id, &hostname)?, stop_rx.clone()));
    let responding = if cfg.response.enabled {
        info!(never_block = ?cfg.response.never_block, "response commands on (IP block/unblock after approval)");
        Some(tokio::spawn(respond::run(respond::Responder::new(&cfg, agent_id).await?, stop_rx.clone())))
    } else {
        None
    };
    let reporting = if cfg.inventory.enabled {
        Some(tokio::spawn(inventory::run(inventory::Reporter::new(&cfg, agent_id, &hostname)?, stop_rx.clone())))
    } else {
        None
    };

    shutdown.await;
    info!("shutting down, flushing pending lines");
    let _ = stop_tx.send(true);
    for t in tails {
        let _ = t.await;
    }
    let _ = beating.await;
    if let Some(r) = responding {
        let _ = r.await;
    }
    if let Some(r) = reporting {
        let _ = r.await;
    }
    if tokio::time::timeout(Duration::from_secs(15), shipping).await.is_err() {
        warn!("shipper did not finish in 15s; unsent lines stay in memory only if not spooled");
    }
    Ok(())
}

fn make_source(src: &SourceConfig, cfg: &AgentConfig, agent_id: AgentId, hostname: &str) -> Box<dyn Source> {
    match src.kind {
        SourceKind::WindowsEventLog => Box::new(WinEventLog::new(
            src.channel.as_deref().expect("validated: event log sources have a channel"),
            &src.event_ids,
            src.from_beginning,
            &cfg.state_dir,
            agent_id,
            hostname.to_owned(),
            cfg.batch.max_lines,
        )),
        _ => Box::new(FileTail::new(src, &cfg.state_dir, agent_id, hostname.to_owned(), cfg.batch.max_lines)),
    }
}

struct Args {
    config: PathBuf,
    service: bool,
}

impl Args {
    fn parse() -> Result<Self> {
        let default = if cfg!(windows) { r"C:\ProgramData\Vigil\agent.toml" } else { "/etc/vigil/agent.toml" };
        let mut out = Self { config: PathBuf::from(default), service: false };
        let mut args = std::env::args().skip(1);
        while let Some(a) = args.next() {
            match a.as_str() {
                "--config" | "-c" => {
                    out.config = PathBuf::from(args.next().context("--config needs a path")?);
                }
                "--service" => out.service = true,
                other => bail!("unknown argument `{other}`. usage: vigil-agent [--config <path>] [--service]"),
            }
        }
        Ok(out)
    }
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut term = signal(SignalKind::terminate()).expect("install SIGTERM handler");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = term.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
