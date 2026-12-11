//! Read endpoints for checking ingest by eye: JSON stats, recent logs, and a
//! small auto-refreshing HTML page. Temporary until the React UI exists.

use axum::Json;
use axum::extract::{Query, State};
use axum::response::Html;
use serde::Deserialize;
use vigil_common::raw::RawLog;

use crate::state::{AppState, Stats};

#[derive(Deserialize)]
pub struct LogsQuery {
    limit: Option<usize>,
}

pub async fn stats(State(state): State<AppState>) -> Json<Stats> {
    Json(state.stats())
}

pub async fn logs(State(state): State<AppState>, Query(q): Query<LogsQuery>) -> Json<Vec<RawLog>> {
    Json(state.recent(q.limit.unwrap_or(100).min(1_000)))
}

pub async fn page() -> Html<&'static str> {
    Html(PAGE)
}

const PAGE: &str = r#"<!DOCTYPE html>
<html lang="ko"><head><meta charset="utf-8"><title>Vigil 수집 서버</title>
<style>
body{font-family:system-ui,sans-serif;margin:24px;color:#1f2328;background:#fff}
h1{font-size:20px}h2{font-size:15px;margin-top:24px}
table{border-collapse:collapse;width:100%;font-size:13px}
th,td{border-bottom:1px solid #d0d7de;padding:6px 8px;text-align:left;vertical-align:top}
th{background:#f6f8fa}td.p{font-family:ui-monospace,monospace;white-space:pre-wrap;word-break:break-all}
.k{display:inline-block;margin-right:24px}.k b{font-size:22px;display:block}
</style></head><body>
<h1>Algieba Vigil · 수집 서버 (dev)</h1>
<div><span class="k">총 로그<b id="tl">-</b></span><span class="k">배치<b id="tb">-</b></span><span class="k">갱신<b id="ts">-</b></span></div>
<h2>호스트 / 소스</h2>
<table><thead><tr><th>호스트</th><th>데이터셋</th><th>건수</th><th>마지막 수신</th><th>에이전트 ID</th></tr></thead><tbody id="src"></tbody></table>
<h2>최근 로그 (50건)</h2>
<table><thead><tr><th>수집 시각</th><th>호스트</th><th>데이터셋</th><th>원문</th></tr></thead><tbody id="logs"></tbody></table>
<script>
const esc=s=>String(s).replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
const ds={windows_event_log:'windows.eventlog',journald:'linux.journald',linux_auth_log:'linux.auth',suricata_eve:'suricata.eve',syslog:'syslog'};
async function tick(){
 try{
  const s=await (await fetch('/api/v1/stats')).json();
  tl.textContent=s.total_logs;tb.textContent=s.total_batches;ts.textContent=new Date().toLocaleTimeString();
  src.innerHTML=s.sources.map(x=>`<tr><td>${esc(x.hostname)}</td><td>${x.dataset}</td><td>${x.count}</td><td>${esc(x.last_seen)}</td><td>${esc(x.agent_id)}</td></tr>`).join('');
  const l=await (await fetch('/api/v1/logs?limit=50')).json();
  logs.innerHTML=l.map(x=>`<tr><td>${esc(x.collected_at)}</td><td>${esc(x.hostname)}</td><td>${ds[x.source]||x.source}</td><td class="p">${esc(x.payload)}</td></tr>`).join('');
 }catch(e){ts.textContent='연결 끊김'}
}
tick();setInterval(tick,2000);
</script></body></html>"#;
