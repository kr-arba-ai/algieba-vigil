//! vigil-server: receives logs from agents, normalizes them, runs detection
//! and groups alerts into events.
//!
//! Dev phase: plain HTTP (mTLS later). Logs go to ClickHouse, alerts and
//! events to PostgreSQL.
//!
//! Environment:
//! - `VIGIL_LISTEN` (default `0.0.0.0:7514`)
//! - `VIGIL_PG_URL` (`postgres://user:pass@host:5432/vigil`)
//! - `VIGIL_CH_URL` (`http://host:8123`), `VIGIL_CH_USER` (default `vigil`),
//!   `VIGIL_CH_PASSWORD`, `VIGIL_CH_DATABASE` (default `vigil`)
//! - `VIGIL_LOG_RETENTION_DAYS` (default 30)
//! - `ANTHROPIC_API_KEY`: turns on the AI analysis button;
//!   `VIGIL_AI_MODEL` (default `claude-opus-5-5`)
//! - `VIGIL_WEB_DIR`: built React UI (default `web/dist`)

mod agents;
mod ai;
mod ingest;
mod parse;
mod state;
mod triage;
mod view;
mod web;

use std::net::SocketAddr;
use std::sync::Arc;

use anyhow::{Context, Result};
use axum::Router;
use axum::extract::DefaultBodyLimit;
use axum::routing::{get, post};
use tracing::info;

use vigil_ai::claude::{ClaudeAnalyzer, ClaudeConfig};
use vigil_common::module::Analyzer;
use vigil_store::{Store, StoreConfig};

use crate::state::AppState;

/// Compressed request body limit. Decompressed size is capped in `ingest`.
const MAX_BODY_BYTES: usize = 16 * 1024 * 1024;

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();

    let listen: SocketAddr = std::env::var("VIGIL_LISTEN")
        .unwrap_or_else(|_| "0.0.0.0:7514".into())
        .parse()
        .context("VIGIL_LISTEN must be host:port")?;

    let store = Store::connect(&store_config()?).await.context("connecting storage")?;
    let app = router(AppState::new(store, analyzer()?).await.context("restoring detection state")?);
    let listener = tokio::net::TcpListener::bind(listen)
        .await
        .with_context(|| format!("binding {listen}"))?;
    info!(%listen, "vigil-server listening (dev mode: plain HTTP)");
    axum::serve(listener, app)
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
            info!("shutting down");
        })
        .await?;
    Ok(())
}

fn store_config() -> Result<StoreConfig> {
    let var = |k: &str| std::env::var(k).with_context(|| format!("{k} is not set"));
    let or = |k: &str, d: &str| std::env::var(k).unwrap_or_else(|_| d.to_owned());
    Ok(StoreConfig {
        postgres_url: var("VIGIL_PG_URL")?,
        clickhouse_url: var("VIGIL_CH_URL")?,
        clickhouse_user: or("VIGIL_CH_USER", "vigil"),
        clickhouse_password: var("VIGIL_CH_PASSWORD")?,
        clickhouse_database: or("VIGIL_CH_DATABASE", "vigil"),
        log_retention_days: or("VIGIL_LOG_RETENTION_DAYS", "30").parse().context("VIGIL_LOG_RETENTION_DAYS")?,
    })
}

/// Claude analyzer when an API key is set; otherwise AI stays off.
fn analyzer() -> Result<Option<Arc<dyn Analyzer>>> {
    let Some(cfg) = ClaudeConfig::from_env() else {
        info!("AI analysis off (ANTHROPIC_API_KEY not set)");
        return Ok(None);
    };
    let a = ClaudeAnalyzer::new(cfg).context("creating Claude client")?;
    info!(model = a.model(), "AI analysis on");
    Ok(Some(Arc::new(a)))
}

fn router(state: AppState) -> Router {
    let api = Router::new()
        .route("/legacy", get(view::legacy_page))
        .route("/healthz", get(|| async { "ok" }))
        .route("/api/v1/ingest", post(ingest::ingest))
        .route("/api/v1/heartbeat", post(agents::heartbeat))
        .route("/api/v1/agents", get(agents::agents))
        .route("/api/v1/stats", get(view::stats))
        .route("/api/v1/logs", get(view::logs))
        .route("/api/v1/alerts", get(view::alerts))
        .route("/api/v1/alerts/hourly", get(view::alerts_hourly))
        .route("/api/v1/events", get(view::events))
        .route("/api/v1/events/{id}", get(view::event).patch(triage::patch_event))
        .route("/api/v1/events/{id}/logs", get(view::event_logs))
        .route("/api/v1/events/{id}/notes", post(triage::add_note))
        .route("/api/v1/events/{id}/ai-analysis", post(ai::analyze_event));
    web::with_ui(api).layer(DefaultBodyLimit::max(MAX_BODY_BYTES)).with_state(state)
}
