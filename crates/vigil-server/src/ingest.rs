//! `POST /api/v1/ingest`: gzip NDJSON of `RawLog`, one per line.
//!
//! Status codes follow what the agent's shipper expects:
//! 2xx = accepted, 4xx = batch is bad (agent drops it), 5xx/429 = retry later.

use std::io::Read;

use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use flate2::read::GzDecoder;
use tracing::{debug, error, warn};
use vigil_common::raw::RawLog;

use crate::state::AppState;

/// Guards against gzip bombs.
const MAX_DECOMPRESSED_BYTES: u64 = 64 * 1024 * 1024;

pub async fn ingest(State(state): State<AppState>, headers: HeaderMap, body: Bytes) -> Response {
    let agent = header(&headers, "x-vigil-agent-id").unwrap_or("-").to_owned();
    let gzipped = header(&headers, "content-encoding").is_some_and(|v| v.eq_ignore_ascii_case("gzip"));

    let text = match decode(&body, gzipped) {
        Ok(t) => t,
        Err(e) => {
            warn!(%agent, error = %e, "rejected batch: bad body");
            return (StatusCode::BAD_REQUEST, e).into_response();
        }
    };

    let mut logs = Vec::new();
    for (i, line) in text.lines().enumerate().filter(|(_, l)| !l.trim().is_empty()) {
        match serde_json::from_str::<RawLog>(line) {
            Ok(log) => logs.push(log),
            Err(e) => {
                warn!(%agent, line = i + 1, error = %e, "rejected batch: bad NDJSON line");
                return (StatusCode::BAD_REQUEST, format!("line {}: {e}", i + 1)).into_response();
            }
        }
    }

    let n = logs.len();
    if let Some(first) = logs.first() {
        debug!(%agent, host = %first.hostname, dataset = first.source.dataset(), n, "batch accepted");
    }
    if let Err(e) = state.ingest(logs).await {
        // Logs were not stored: 503 makes the agent keep the batch and retry.
        error!(%agent, n, error = %e, "storing batch failed");
        return (StatusCode::SERVICE_UNAVAILABLE, "storage unavailable").into_response();
    }
    (StatusCode::ACCEPTED, format!("{{\"accepted\":{n}}}")).into_response()
}

fn header<'a>(h: &'a HeaderMap, name: &str) -> Option<&'a str> {
    h.get(name).and_then(|v| v.to_str().ok())
}

fn decode(body: &[u8], gzipped: bool) -> Result<String, String> {
    let mut out = String::new();
    if gzipped {
        GzDecoder::new(body)
            .take(MAX_DECOMPRESSED_BYTES + 1)
            .read_to_string(&mut out)
            .map_err(|e| format!("gzip/utf-8: {e}"))?;
        if out.len() as u64 > MAX_DECOMPRESSED_BYTES {
            return Err("decompressed batch too large".into());
        }
    } else {
        out = std::str::from_utf8(body).map_err(|e| format!("utf-8: {e}"))?.to_owned();
    }
    Ok(out)
}
