//! vigil-server: receives logs from agents, normalizes them, runs detection
//! and groups alerts into events.
//!
//! Phase 1 (dev): plain HTTP, everything kept in memory only. Storage
//! (ClickHouse, Postgres) and mTLS come later.
//!
//! Usage: `vigil-server` — listens on `VIGIL_LISTEN` (default `0.0.0.0:7514`).

mod ingest;
mod parse;
mod state;
mod view;

use std::net::SocketAddr;

use anyhow::{Context, Result};
use axum::Router;
use axum::extract::DefaultBodyLimit;
use axum::routing::{get, post};
use tracing::info;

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

    let app = router(AppState::new(5_000));
    let listener = tokio::net::TcpListener::bind(listen)
        .await
        .with_context(|| format!("binding {listen}"))?;
    info!(%listen, "vigil-server listening (dev mode: plain HTTP, memory only)");
    axum::serve(listener, app)
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
            info!("shutting down");
        })
        .await?;
    Ok(())
}

fn router(state: AppState) -> Router {
    Router::new()
        .route("/", get(view::page))
        .route("/healthz", get(|| async { "ok" }))
        .route("/api/v1/ingest", post(ingest::ingest))
        .route("/api/v1/stats", get(view::stats))
        .route("/api/v1/logs", get(view::logs))
        .route("/api/v1/alerts", get(view::alerts))
        .route("/api/v1/events", get(view::events))
        .route("/api/v1/events/{id}", get(view::event))
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTES))
        .with_state(state)
}
