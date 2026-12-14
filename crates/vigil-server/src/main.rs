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
//! - `VIGIL_RULES_DIR`: Aegis Sigma rule files (default `rules/sigma`)
//! - `VIGIL_PLAYBOOKS_DIR`: SOAR playbook files (default `playbooks`)
//! - `VIGIL_SOAR_PROTECT`: addresses playbooks never block, comma separated
//!   (`192.0.2.10, 198.51.100.0/24`); loopback and the like always are
//! - `VIGIL_VULN_ONLINE=0`: no vulnerability lookups (OSV.dev, CISA KEV,
//!   FIRST EPSS); only package names and versions are ever sent
//! - `VIGIL_ADMIN_PASSWORD` (+ `VIGIL_ADMIN_USER`, default `admin`): creates
//!   the first admin when there are no accounts yet
//! - `VIGIL_COOKIE_SECURE=1`: mark the session cookie `Secure` (HTTPS only)

mod agents;
mod ai;
mod auth;
mod ingest;
mod parse;
mod rules;
mod soar;
mod state;
mod triage;
mod view;
mod vuln;
mod web;

use std::net::SocketAddr;
use std::sync::Arc;

use anyhow::{Context, Result};
use axum::Router;
use axum::extract::DefaultBodyLimit;
use axum::middleware;
use axum::routing::{get, patch, post};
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
    auth::bootstrap(&store).await.context("creating the first admin")?;
    auth::spawn_session_pruner(store.clone());
    let rules_dir = std::env::var("VIGIL_RULES_DIR").unwrap_or_else(|_| "rules/sigma".into());
    let rules = vigil_detect::catalog::Rules::load(std::path::Path::new(&rules_dir));
    rules::log_load(&rules.current());
    let guard = vigil_soar::Guard::from_list(&std::env::var("VIGIL_SOAR_PROTECT").unwrap_or_default())
        .map_err(anyhow::Error::msg)
        .context("VIGIL_SOAR_PROTECT")?;
    let playbooks_dir = std::env::var("VIGIL_PLAYBOOKS_DIR").unwrap_or_else(|_| "playbooks".into());
    let soar = soar::Soar::load(std::path::Path::new(&playbooks_dir), guard);
    let vulns = vuln::Vulns::new();
    vulns.spawn(store.clone());
    let app = router(AppState::new(store, analyzer()?, rules, soar, vulns).await.context("restoring detection state")?);
    let listener = tokio::net::TcpListener::bind(listen)
        .await
        .with_context(|| format!("binding {listen}"))?;
    info!(%listen, "vigil-server listening (dev mode: plain HTTP)");
    axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>())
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
    // Behind login. Role checks happen in the handlers.
    let protected = Router::new()
        .route("/api/v1/auth/logout", post(auth::logout))
        .route("/api/v1/auth/me", get(auth::me))
        .route("/api/v1/auth/password", post(auth::change_password))
        .route("/api/v1/auth/audit", get(auth::audit_log))
        .route("/api/v1/users", get(auth::list_users).post(auth::create_user))
        .route("/api/v1/users/{id}", patch(auth::patch_user))
        .route("/api/v1/agents", get(agents::agents))
        .route("/api/v1/rules", get(rules::list))
        .route("/api/v1/rules/reload", post(rules::reload))
        .route("/api/v1/rules/test", post(rules::test))
        .route("/api/v1/rules/{id}", get(rules::detail).patch(rules::patch))
        .route("/api/v1/actions", get(soar::list))
        .route("/api/v1/actions/{id}/approve", post(soar::approve))
        .route("/api/v1/actions/{id}/decline", post(soar::decline))
        .route("/api/v1/actions/{id}/release", post(soar::release))
        .route("/api/v1/playbooks", get(soar::playbooks))
        .route("/api/v1/playbooks/reload", post(soar::reload))
        .route("/api/v1/vulns", get(vuln::api::list))
        .route("/api/v1/vulns/rescan", post(vuln::api::rescan))
        .route("/api/v1/events/{id}/vulns", get(vuln::api::for_event))
        .route("/api/v1/stats", get(view::stats))
        .route("/api/v1/logs", get(view::logs))
        .route("/api/v1/alerts", get(view::alerts))
        .route("/api/v1/alerts/hourly", get(view::alerts_hourly))
        .route("/api/v1/events", get(view::events))
        .route("/api/v1/events/{id}", get(view::event).patch(triage::patch_event))
        .route("/api/v1/events/{id}/logs", get(view::event_logs))
        .route("/api/v1/events/{id}/notes", post(triage::add_note))
        .route("/api/v1/events/{id}/ai-analysis", post(ai::analyze_event))
        .route_layer(middleware::from_fn_with_state(state.clone(), auth::require_auth));

    // Open: agents (mTLS later), health, the login itself, the old page
    // (its API calls still need a session).
    let open = Router::new()
        .route("/healthz", get(|| async { "ok" }))
        .route("/legacy", get(view::legacy_page))
        .route("/api/v1/ingest", post(ingest::ingest))
        .route("/api/v1/heartbeat", post(agents::heartbeat))
        .route("/api/v1/agent/poll", post(soar::poll))
        .route("/api/v1/agent/inventory", post(vuln::api::inventory))
        .route("/api/v1/auth/login", post(auth::login));

    web::with_ui(protected.merge(open)).layer(DefaultBodyLimit::max(MAX_BODY_BYTES)).with_state(state)
}
