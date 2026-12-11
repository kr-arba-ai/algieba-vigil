// 로그 검색: free text over the raw line plus field filters. Filters live in
// the URL, so entity menus elsewhere open this screen pre-filtered.

import { useNavigate, useSearch } from "@tanstack/react-router";
import { type FormEvent, useMemo, useState } from "react";
import { useLogs, useStats } from "../api/queries";
import type { LogQuery } from "../api/types";
import { Page, PageHeader } from "../components/Layout";
import { LogTable } from "../components/LogTable";
import { Card, ErrorBox, Loading } from "../components/States";
import { datasetKo } from "../lib/format";
import type { LogsSearch } from "../router";
import { FilterChip } from "./Events";

export const timeRanges = ["15m", "1h", "24h", "7d", "all"] as const;
export type TimeRange = (typeof timeRanges)[number];
const rangeKo: Record<TimeRange, string> = { "15m": "최근 15분", "1h": "최근 1시간", "24h": "최근 24시간", "7d": "최근 7일", all: "전체 기간" };
const rangeMs: Record<TimeRange, number | null> = { "15m": 15 * 60e3, "1h": 3600e3, "24h": 86400e3, "7d": 7 * 86400e3, all: null };

const PAGE = 200;

export function LogSearchPage() {
  const search = useSearch({ from: "/_app/logs" });
  const navigate = useNavigate({ from: "/logs" });
  const stats = useStats();
  const range = search.range ?? "24h";

  // "Now" is pinned when a search runs, so the time window (and the cache
  // key) does not drift while results are on screen.
  const [anchor, setAnchor] = useState(() => Date.now());
  const [limit, setLimit] = useState(PAGE);
  const [text, setText] = useState(search.q ?? "");
  const [syncedQ, setSyncedQ] = useState(search.q);
  if (syncedQ !== search.q) {
    // URL changed from outside (entity link, back button): follow it.
    setSyncedQ(search.q);
    setText(search.q ?? "");
  }

  const query: LogQuery = useMemo(() => {
    const ms = rangeMs[range];
    return {
      limit,
      q: search.q,
      host: search.host,
      dataset: search.dataset,
      action: search.action,
      source_ip: search.ip,
      user: search.user,
      since: ms === null ? undefined : new Date(anchor - ms).toISOString(),
    };
  }, [search, range, anchor, limit]);
  const logs = useLogs(query);

  const apply = (patch: Partial<LogsSearch>) => {
    setAnchor(Date.now());
    setLimit(PAGE);
    void navigate({ search: (s) => ({ ...s, ...patch }) });
  };
  const submit = (e: FormEvent) => {
    e.preventDefault();
    apply({ q: text.trim() || undefined });
  };

  const hosts = [...new Set((stats.data?.sources ?? []).map((s) => s.hostname))].sort();
  const datasets = [...new Set((stats.data?.sources ?? []).map((s) => s.dataset))].sort();
  const chips: [keyof LogsSearch, string][] = [
    ["action", "동작"],
    ["ip", "출발지 IP"],
    ["user", "사용자"],
  ];

  return (
    <>
      <PageHeader title="로그 검색" desc="수집한 원본 로그와 파싱 결과를 찾아봅니다. 행을 누르면 원본이 보입니다." />
      <Page>
        <Card bodyClass="p-4 space-y-3">
          <form onSubmit={submit} className="flex gap-2">
            <input
              className="ctl h-10 flex-1 font-mono text-[13px]"
              placeholder="원본 로그에서 찾을 문자열 (예: Failed password, 4625, ET SCAN)"
              value={text}
              onChange={(e) => setText(e.target.value)}
              autoFocus
            />
            <button type="submit" className="btn-primary h-10 px-5">
              검색
            </button>
          </form>
          <div className="flex flex-wrap items-center gap-2">
            <select className="ctl" value={range} onChange={(e) => apply({ range: e.target.value as TimeRange })} aria-label="기간">
              {timeRanges.map((r) => (
                <option key={r} value={r}>
                  {rangeKo[r]}
                </option>
              ))}
            </select>
            <select className="ctl" value={search.host ?? ""} onChange={(e) => apply({ host: e.target.value || undefined })} aria-label="호스트">
              <option value="">호스트 전체</option>
              {hosts.map((h) => (
                <option key={h}>{h}</option>
              ))}
              {search.host && !hosts.includes(search.host) && <option>{search.host}</option>}
            </select>
            <select className="ctl" value={search.dataset ?? ""} onChange={(e) => apply({ dataset: e.target.value || undefined })} aria-label="소스">
              <option value="">소스 전체</option>
              {datasets.map((d) => (
                <option key={d} value={d}>
                  {datasetKo[d] ?? d}
                </option>
              ))}
            </select>
            <FieldInput label="동작" placeholder="logon-failed" value={search.action} onApply={(v) => apply({ action: v })} />
            <FieldInput label="출발지 IP" placeholder="10.0.0.5" value={search.ip} onApply={(v) => apply({ ip: v })} mono />
            <FieldInput label="사용자" placeholder="root" value={search.user} onApply={(v) => apply({ user: v })} />
            {chips.map(([k, label]) =>
              search[k] ? <FilterChip key={k} label={`${label}: ${search[k]}`} onClear={() => apply({ [k]: undefined })} /> : null,
            )}
            {Object.values(search).some(Boolean) && (
              <button type="button" className="ml-auto text-[13px] text-muted hover:text-accent" onClick={() => { setText(""); apply({ q: undefined, range: undefined, host: undefined, dataset: undefined, action: undefined, ip: undefined, user: undefined }); }}>
                조건 모두 지우기
              </button>
            )}
          </div>
        </Card>

        <Card
          bodyClass=""
          title="결과"
          actions={
            logs.data && (
              <span className="text-xs text-muted">
                {logs.isFetching ? "검색 중…" : <>최신순 <b className="num text-fg-2">{logs.data.length}</b>건{logs.data.length >= limit && " (더 있음)"}</>}
              </span>
            )
          }
        >
          {logs.isPending ? (
            <Loading />
          ) : logs.error && !logs.data ? (
            <div className="p-4"><ErrorBox error={logs.error} /></div>
          ) : (
            <>
              <LogTable logs={logs.data ?? []} />
              {logs.data && logs.data.length >= limit && limit < 1000 && (
                <div className="flex justify-center p-3">
                  <button type="button" className="btn" disabled={logs.isFetching} onClick={() => setLimit((l) => Math.min(1000, l + 300))}>
                    더 불러오기
                  </button>
                </div>
              )}
            </>
          )}
        </Card>
      </Page>
    </>
  );
}

/** Small text filter that applies on Enter or blur. */
function FieldInput({
  label,
  placeholder,
  value,
  onApply,
  mono,
}: {
  label: string;
  placeholder: string;
  value?: string;
  onApply: (v: string | undefined) => void;
  mono?: boolean;
}) {
  const [v, setV] = useState(value ?? "");
  const [synced, setSynced] = useState(value);
  if (synced !== value) {
    setSynced(value);
    setV(value ?? "");
  }
  const commit = () => {
    const t = v.trim() || undefined;
    if (t !== value) onApply(t);
  };
  return (
    <input
      className={`ctl w-36 ${mono ? "font-mono text-[12.5px]" : ""}`}
      aria-label={label}
      placeholder={`${label}: ${placeholder}`}
      value={v}
      onChange={(e) => setV(e.target.value)}
      onBlur={commit}
      onKeyDown={(e) => e.key === "Enter" && commit()}
    />
  );
}
