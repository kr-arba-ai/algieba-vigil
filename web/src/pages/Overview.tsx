// 보안 개요: what needs doing now, and whether collection is healthy.
// Deliberately no raw log volume here: that belongs to 로그 검색.

import { Link } from "@tanstack/react-router";
import { lazy, Suspense, useMemo } from "react";
import { useAgents, useAlertsHourly, useEvents, useStats } from "../api/queries";
import type { AgentStatus, AgentView, EventView, SourceStats } from "../api/types";
import { RiskChip, SeverityDot, StatusBadge } from "../components/Chips";
import { Entity } from "../components/Entity";
import { Page, PageHeader } from "../components/Layout";
import { Card, Empty, ErrorBox, Loading } from "../components/States";
import { useUser } from "../lib/session";
import { ago, datasetKo, type Severity, severities, severityKo, severityOf } from "../lib/format";
import { useNow } from "../lib/useNow";
import type { EventsSearch } from "../router";
import { SoarCard } from "./overview/SoarCard";

const AlertTrend = lazy(() => import("./overview/AlertTrend"));

/** Open events shown in 처리할 일 (highest risk first). */
const TODO_MAX = 8;

/** A source with no new log for this long is labelled "로그 없음". */
const SILENT_WARN_MS = 15 * 60_000;

export function OverviewPage() {
  const events = useEvents();
  const me = useUser().login;
  const now = useNow();

  return (
    <>
      <PageHeader title="보안 개요" desc="지금 처리할 일과 수집 상태" />
      <Page>
        {events.error && !events.data ? <ErrorBox error={events.error} /> : <TodoKpis events={events.data} me={me} now={now} />}
        <div className="grid gap-5 xl:grid-cols-[minmax(0,2fr)_minmax(0,1fr)]">
          <TodoList events={events.data} loading={events.isPending} now={now} />
          <div className="flex min-w-0 flex-col gap-5">
            <CollectionHealth now={now} />
            <SoarCard now={now} />
          </div>
        </div>
        <TrendCard />
      </Page>
    </>
  );
}

function startOfToday(now: number) {
  const d = new Date(now);
  d.setHours(0, 0, 0, 0);
  return d.getTime();
}

function TodoKpis({ events, me, now }: { events?: EventView[]; me: string; now: number }) {
  const open = (events ?? []).filter((e) => e.status !== "closed");
  const bySev = Object.fromEntries(severities.map((s) => [s, 0])) as Record<Severity, number>;
  for (const e of open) bySev[severityOf(e.risk_score)]++;
  const today = (events ?? []).filter((e) => new Date(e.created_at).getTime() >= startOfToday(now)).length;
  const mine = open.filter((e) => e.owner === me).length;
  const unassigned = open.filter((e) => !e.owner).length;
  const v = (n: number) => (events ? n : "–");

  return (
    <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-4">
      <Link to="/events" search={{ status: "open" }} className="card block p-5 hover:border-line-strong">
        <div className="text-[13px] text-muted">열린 이벤트</div>
        <div className="num mt-1 text-[32px] leading-tight font-bold">{v(open.length)}</div>
        <div className="mt-2 flex flex-wrap gap-x-3 gap-y-1 text-xs text-muted">
          {severities.map((s) => (
            <span key={s} className="inline-flex items-center gap-1">
              <SeverityDot sev={s} />
              {severityKo[s]} <b className="num font-semibold text-fg-2">{v(bySev[s])}</b>
            </span>
          ))}
        </div>
      </Link>
      <Kpi label="오늘 새로 생긴 이벤트" value={v(today)} hint="자정 이후 생성" />
      <Kpi label="내 담당 (열림)" value={v(mine)} hint={`담당자 = ${me}`} search={{ status: "open", owner: me }} accent={mine > 0} />
      <Kpi label="담당자 없음" value={v(unassigned)} hint="배정이 필요한 열린 이벤트" search={{ status: "open", owner: "none" }} warn={unassigned > 0} />
    </div>
  );
}

function Kpi({
  label,
  value,
  hint,
  search,
  accent,
  warn,
}: {
  label: string;
  value: number | string;
  hint: string;
  search?: EventsSearch;
  accent?: boolean;
  warn?: boolean;
}) {
  return (
    <Link to="/events" search={search ?? {}} className="card block p-5 hover:border-line-strong">
      <div className="text-[13px] text-muted">{label}</div>
      <div className={`num mt-1 text-[32px] leading-tight font-bold ${accent ? "text-accent" : warn ? "text-warning" : ""}`}>{value}</div>
      <div className="mt-2 text-xs text-faint">{hint}</div>
    </Link>
  );
}

function TodoList({ events, loading, now }: { events?: EventView[]; loading: boolean; now: number }) {
  const todo = useMemo(
    () =>
      (events ?? [])
        .filter((e) => e.status !== "closed")
        .sort((a, b) => b.risk_score - a.risk_score || b.last_seen.localeCompare(a.last_seen))
        .slice(0, TODO_MAX),
    [events],
  );
  return (
    <Card
      title={
        <>
          처리할 일 <span className="ml-1.5 text-xs font-normal text-muted">위험도 순 상위 {TODO_MAX}건</span>
        </>
      }
      bodyClass=""
      actions={
        <Link to="/events" search={{ status: "open" }} className="text-xs font-medium text-accent hover:underline">
          전체 보기
        </Link>
      }
    >
      {loading ? (
        <Loading />
      ) : todo.length === 0 ? (
        <Empty title="열린 이벤트가 없습니다">새 알림이 묶이면 여기에 위험도 순으로 나타납니다.</Empty>
      ) : (
        <ul>
          {todo.map((e) => (
            <li key={e.id} className="flex items-center gap-3 border-b border-line px-5 py-3 last:border-b-0">
              {/* Fixed-width columns, so titles, IDs, owners and statuses line up across rows. */}
              <span className="flex w-[4.5rem] shrink-0 *:w-full *:justify-center">
                <RiskChip score={e.risk_score} />
              </span>
              <div className="min-w-0 flex-1">
                <Link
                  to="/events/$eventId"
                  params={{ eventId: String(e.id) }}
                  className="block truncate font-medium text-fg hover:text-accent"
                >
                  {e.title}
                </Link>
                <div className="mt-0.5 flex items-center gap-2 text-xs text-muted">
                  {/* -mx-0.5 cancels the button padding so the ID starts under the title. */}
                  <Entity type="event" value={e.id} className="-mx-0.5" />
                  <span>·</span>
                  <span>알림 {e.alert_count}건</span>
                  <span>·</span>
                  <span>{ago(e.last_seen, now)}</span>
                </div>
              </div>
              <span className="hidden w-20 shrink-0 truncate text-center text-xs text-muted sm:block" title={e.owner ?? undefined}>
                {e.owner ?? <span className="text-warning">미배정</span>}
              </span>
              <span className="flex w-[4.75rem] shrink-0 *:w-full *:justify-center">
                <StatusBadge status={e.status} />
              </span>
            </li>
          ))}
        </ul>
      )}
    </Card>
  );
}

const agentStatusKo: Record<AgentStatus, string> = { online: "응답 중", offline: "응답 없음", no_heartbeat: "하트비트 없음" };

/**
 * Agent liveness comes from heartbeats (every minute). A source that is
 * quiet while its agent answers is shown as "로그 없음", not as a fault:
 * Windows Security, for instance, can be silent for long stretches.
 */
function CollectionHealth({ now }: { now: number }) {
  const stats = useStats();
  const agents = useAgents();
  const sources = stats.data?.sources ?? [];
  const list = agents.data ?? [];

  const offline = list.filter((a) => a.status === "offline");
  const legacy = list.filter((a) => a.status === "no_heartbeat");
  const quiet = sources.filter((s) => now - new Date(s.last_seen).getTime() > SILENT_WARN_MS);
  const allOk = offline.length === 0 && legacy.length === 0;
  const error = agents.error ?? stats.error;

  return (
    <Card title="수집 상태" bodyClass="">
      {agents.isPending || stats.isPending ? (
        <Loading />
      ) : error && !(agents.data && stats.data) ? (
        <div className="p-4">
          <ErrorBox error={error} />
        </div>
      ) : list.length === 0 ? (
        <Empty title="연결된 에이전트가 없습니다">에이전트를 설치하면 여기에 나타납니다.</Empty>
      ) : (
        <>
          <div
            className={`mx-4 mt-4 rounded-ctl px-3 py-2.5 text-[13px] ${
              offline.length ? "bg-danger-soft text-danger" : allOk ? "bg-success-bg text-success" : "bg-warning-bg text-warning"
            }`}
          >
            {allOk ? (
              <>에이전트 {list.length}대 모두 응답 중</>
            ) : (
              <>
                {offline.length > 0 && <div>응답 없는 에이전트 {offline.length}대: {offline.map((a) => a.hostname).join(", ")}</div>}
                {legacy.length > 0 && <div>하트비트를 보내지 않는 구버전 에이전트 {legacy.length}대 (재설치 필요)</div>}
              </>
            )}
          </div>
          <ul className="px-4 pt-3">
            {list.map((a) => (
              <AgentRow key={a.agent_id} a={a} now={now} />
            ))}
          </ul>
          <div className="mx-4 mt-2 border-t border-line pt-3 pb-1 text-xs font-semibold text-muted">수집원 (마지막 로그)</div>
          <ul className="px-4 pb-3">
            {sources.map((s) => (
              <SourceRow key={`${s.hostname}/${s.dataset}`} s={s} now={now} />
            ))}
          </ul>
          {quiet.length > 0 && (
            <p className="px-4 pb-4 text-xs text-faint">
              15분 넘게 새 로그가 없는 수집원 {quiet.length}개. 에이전트가 응답 중이면 해당 소스에 기록할 일이 없었던 것입니다.
            </p>
          )}
        </>
      )}
    </Card>
  );
}

function AgentRow({ a, now }: { a: AgentView; now: number }) {
  const dot = a.status === "online" ? "bg-success" : a.status === "offline" ? "bg-danger" : "bg-warning";
  const beat = a.agent?.last_heartbeat;
  return (
    <li className="flex items-center gap-2.5 py-1.5 text-[13px]">
      <span className={`size-2 shrink-0 rounded-full ${dot}`} />
      <Entity type="host" value={a.hostname} />
      <span className={`text-xs ${a.status === "online" ? "text-muted" : a.status === "offline" ? "text-danger" : "text-warning"}`}>
        {agentStatusKo[a.status]}
      </span>
      {a.agent && <span className="font-mono text-[11px] text-faint">v{a.agent.version}</span>}
      {a.agent && a.agent.spool_pending > 0 && <span className="text-xs text-warning">미전송 {a.agent.spool_pending}묶음</span>}
      <span className="ml-auto shrink-0 text-xs text-faint" title="마지막 하트비트">
        {beat ? ago(beat, now) : a.last_log ? `로그 ${ago(a.last_log, now)}` : "–"}
      </span>
    </li>
  );
}

function SourceRow({ s, now }: { s: SourceStats; now: number }) {
  const age = now - new Date(s.last_seen).getTime();
  return (
    <li className="flex items-center gap-2.5 py-1 text-[13px]">
      <span className="truncate text-fg-2">{s.hostname}</span>
      <span className="truncate text-muted">{datasetKo[s.dataset] ?? s.dataset}</span>
      <span className="ml-auto shrink-0 text-xs text-faint">
        {age > SILENT_WARN_MS ? "로그 없음 · " : ""}
        {ago(s.last_seen, now)}
      </span>
    </li>
  );
}

function TrendCard() {
  const { data, error } = useAlertsHourly(24);
  const total = data?.reduce((n, h) => n + h.count, 0);
  return (
    <Card
      title="시간별 알림 (최근 24시간)"
      actions={total !== undefined && <span className="text-xs text-muted">합계 <b className="num text-fg-2">{total}</b>건</span>}
    >
      {error && !data ? (
        <ErrorBox error={error} />
      ) : !data ? (
        <div className="h-[200px]" />
      ) : (
        <Suspense fallback={<div className="h-[200px]" />}>
          <AlertTrend data={data} />
        </Suspense>
      )}
    </Card>
  );
}
