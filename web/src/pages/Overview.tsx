// 보안 개요: what needs doing now, and whether collection is healthy.
// Deliberately no raw log volume here: that belongs to 로그 검색.

import { Link } from "@tanstack/react-router";
import { lazy, Suspense, useMemo } from "react";
import { useAlertsHourly, useEvents, useStats } from "../api/queries";
import type { EventView, SourceStats } from "../api/types";
import { RiskChip, SeverityDot, StatusBadge } from "../components/Chips";
import { Entity } from "../components/Entity";
import { Page, PageHeader } from "../components/Layout";
import { Card, Empty, ErrorBox, Loading } from "../components/States";
import { useAnalyst } from "../lib/analyst";
import { ago, datasetKo, type Severity, severities, severityKo, severityOf } from "../lib/format";
import { useNow } from "../lib/useNow";
import type { EventsSearch } from "../router";

const AlertTrend = lazy(() => import("./overview/AlertTrend"));

/** A source that sent nothing for this long is flagged. */
const SILENT_WARN_MS = 15 * 60_000;
const SILENT_DANGER_MS = 60 * 60_000;
const AGENT_DOWN_MS = 5 * 60_000;

export function OverviewPage() {
  const events = useEvents();
  const me = useAnalyst();
  const now = useNow();

  return (
    <>
      <PageHeader title="보안 개요" desc="지금 처리할 일과 수집 상태" />
      <Page>
        {events.error && !events.data ? <ErrorBox error={events.error} /> : <TodoKpis events={events.data} me={me} now={now} />}
        <div className="grid gap-5 xl:grid-cols-[minmax(0,2fr)_minmax(0,1fr)]">
          <TodoList events={events.data} loading={events.isPending} now={now} />
          <CollectionHealth now={now} />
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
        .slice(0, 8),
    [events],
  );
  return (
    <Card
      title="처리할 일"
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
              <RiskChip score={e.risk_score} />
              <div className="min-w-0 flex-1">
                <Link
                  to="/events/$eventId"
                  params={{ eventId: String(e.id) }}
                  className="block truncate font-medium text-fg hover:text-accent"
                >
                  {e.title}
                </Link>
                <div className="mt-0.5 flex items-center gap-2 text-xs text-muted">
                  <Entity type="event" value={e.id} />
                  <span>·</span>
                  <span>알림 {e.alert_count}건</span>
                  <span>·</span>
                  <span>{ago(e.last_seen, now)}</span>
                </div>
              </div>
              <span className="hidden text-xs text-muted sm:block">{e.owner ?? <span className="text-warning">미배정</span>}</span>
              <StatusBadge status={e.status} />
            </li>
          ))}
        </ul>
      )}
    </Card>
  );
}

interface AgentHealth {
  id: string;
  host: string;
  lastSeen: number;
}

function CollectionHealth({ now }: { now: number }) {
  const { data, error, isPending } = useStats();
  const sources = data?.sources ?? [];

  const agents = new Map<string, AgentHealth>();
  for (const s of sources) {
    const t = new Date(s.last_seen).getTime();
    const a = agents.get(s.agent_id);
    if (!a || t > a.lastSeen) agents.set(s.agent_id, { id: s.agent_id, host: s.hostname, lastSeen: t });
  }
  const downAgents = [...agents.values()].filter((a) => now - a.lastSeen > AGENT_DOWN_MS);
  const silent = sources.filter((s) => now - new Date(s.last_seen).getTime() > SILENT_WARN_MS);
  const allOk = downAgents.length === 0 && silent.length === 0;

  return (
    <Card title="수집 상태" bodyClass="">
      {isPending ? (
        <Loading />
      ) : error && !data ? (
        <div className="p-4">
          <ErrorBox error={error} />
        </div>
      ) : sources.length === 0 ? (
        <Empty title="아직 수집된 로그가 없습니다">에이전트를 설치하면 여기에 수집원이 나타납니다.</Empty>
      ) : (
        <>
          <div className={`mx-4 mt-4 rounded-ctl px-3 py-2.5 text-[13px] ${allOk ? "bg-success-bg text-success" : "bg-warning-bg text-warning"}`}>
            {allOk ? (
              <>에이전트 {agents.size}대, 수집원 {sources.length}개 모두 정상</>
            ) : (
              <>
                {downAgents.length > 0 && <div>응답 없는 에이전트 {downAgents.length}대</div>}
                {silent.length > 0 && <div>15분 넘게 조용한 수집원 {silent.length}개</div>}
              </>
            )}
          </div>
          <ul className="px-4 py-3">
            {sources.map((s) => (
              <SourceRow key={`${s.hostname}/${s.dataset}`} s={s} now={now} />
            ))}
          </ul>
        </>
      )}
    </Card>
  );
}

function SourceRow({ s, now }: { s: SourceStats; now: number }) {
  const age = now - new Date(s.last_seen).getTime();
  const dot = age > SILENT_DANGER_MS ? "bg-danger" : age > SILENT_WARN_MS ? "bg-warning" : "bg-success";
  return (
    <li className="flex items-center gap-2.5 py-1.5 text-[13px]">
      <span className={`size-2 shrink-0 rounded-full ${dot}`} />
      <Entity type="host" value={s.hostname} />
      <span className="truncate text-muted">{datasetKo[s.dataset] ?? s.dataset}</span>
      <span className={`ml-auto shrink-0 text-xs ${age > SILENT_WARN_MS ? "text-warning" : "text-faint"}`}>{ago(s.last_seen, now)}</span>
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
