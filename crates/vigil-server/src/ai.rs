//! `POST /api/v1/events/{id}/ai-analysis`: the "AI로 분석하기" button.
//!
//! Runs only when a user asks. Builds the event context, pseudonymizes it
//! (Prompt module), sends it to Claude, puts the real values back into the
//! answer and records it in the event history. The response also returns
//! exactly what was sent, so the user can see that no raw identifier left.

use axum::{Extension, Json};
use axum::extract::{Path, State};
use axum::http::StatusCode;
use serde::{Deserialize, Serialize};
use vigil_ai::{context, redact};
use vigil_common::Timestamp;
use vigil_common::event::{ActivityKind, EventActivity};
use vigil_common::ids::{EventId, LogId};
use vigil_common::module::{AnalysisKind, AnalysisRequest, AnalysisResult, ModelTier, Verdict};

use vigil_store::Role;

use crate::auth::{CurrentUser, need};
use crate::state::AppState;
use crate::view::{ApiResult, parse_event_id, unavailable};

const MAX_OUTPUT_TOKENS: u32 = 16_000;

#[derive(Deserialize, Default)]
pub struct AnalyzeRequest {
    /// `fast` (lower effort) or `deep` (default).
    tier: Option<ModelTier>,
}

#[derive(Serialize)]
pub struct AnalyzeResponse {
    /// With the real values restored.
    result: AnalysisResult,
    /// The pseudonymized text that was sent.
    sent_context: String,
    /// Original -> placeholder. Never sent.
    mappings: Vec<(String, String)>,
    log_count: usize,
}

pub async fn analyze_event(
    State(state): State<AppState>,
    Extension(me): Extension<CurrentUser>,
    Path(id): Path<String>,
    body: Option<Json<AnalyzeRequest>>,
) -> ApiResult<AnalyzeResponse> {
    need(&me.user, Role::Analyst)?;
    let req = body.map(|Json(b)| b).unwrap_or_default();
    let id: EventId = parse_event_id(&id)?;
    let Some(analyzer) = state.ai.clone() else {
        return Err((
            StatusCode::SERVICE_UNAVAILABLE,
            "AI가 설정되지 않았습니다. 서버에 ANTHROPIC_API_KEY를 설정하세요".into(),
        ));
    };
    let (event, alerts) = state
        .store
        .event(id)
        .await
        .map_err(unavailable)?
        .ok_or((StatusCode::NOT_FOUND, format!("{id} not found")))?;
    let alerts: Vec<_> = alerts.into_iter().map(|(a, _)| a).collect();
    let log_ids: Vec<LogId> = alerts.iter().flat_map(|a| a.log_ids.iter().copied()).collect();
    let logs = state.store.logs_by_ids(&log_ids, context::MAX_LOGS).await.map_err(unavailable)?;

    let ctx = context::build(&event, &alerts, &logs);
    let redacted = ctx.pseudonymizer().redact_mut(&ctx.text);
    let mut result = analyzer
        .analyze(AnalysisRequest {
            kind: AnalysisKind::EventVerdict,
            tier: req.tier.unwrap_or(ModelTier::Deep),
            event_id: Some(id),
            context: redacted.text.clone(),
            max_output_tokens: MAX_OUTPUT_TOKENS,
        })
        .await
        .map_err(|e| (StatusCode::BAD_GATEWAY, e.to_string()))?;
    result.summary = redact::restore(&result.summary, &redacted.mappings);
    result.next_steps = result.next_steps.iter().map(|s| redact::restore(s, &redacted.mappings)).collect();

    let activity = EventActivity {
        event_id: id,
        at: Timestamp::now(),
        actor: me.user.login.clone(),
        kind: ActivityKind::AiAnalysis,
        message: format!("AI 분석 ({}): {} — {}", result.model, verdict_ko(result.verdict), result.summary),
    };
    state.store.add_activity(&activity).await.map_err(unavailable)?;

    Ok(Json(AnalyzeResponse { result, sent_context: redacted.text, mappings: redacted.mappings, log_count: logs.len() }))
}

fn verdict_ko(v: Option<Verdict>) -> &'static str {
    match v {
        Some(Verdict::Malicious) => "악성",
        Some(Verdict::Suspicious) => "의심",
        Some(Verdict::Benign) => "정상",
        None => "판정 없음",
    }
}
