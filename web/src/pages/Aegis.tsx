// Aegis 룰: every detection rule the server runs, whether it is on, and how
// well it works (alerts in the last 7 days, false-positive share of the
// events it raised that analysts closed).

import { Link, useNavigate, useSearch } from "@tanstack/react-router";
import { useMemo, useState } from "react";
import { useReloadRules, useRules } from "../api/queries";
import type { RuleLevel, RuleRow } from "../api/types";
import { LevelText } from "../components/Chips";
import { Page, PageHeader } from "../components/Layout";
import { Card, Empty, ErrorBox, Loading } from "../components/States";
import { ago, dateTime, fmtNum, levelKo } from "../lib/format";
import { hasRole, useUser } from "../lib/session";
import { useNow } from "../lib/useNow";
import type { AegisSearch } from "../router";
import { fpRate, kindKo, originKo } from "./aegis/labels";
import { RuleSwitch } from "./aegis/Switch";

const levels: RuleLevel[] = ["critical", "high", "medium", "low", "informational"];
const levelRank = (l: RuleLevel) => levels.indexOf(l);

function matches(r: RuleRow, s: AegisSearch): boolean {
  if (s.level && r.level !== s.level) return false;
  if (s.origin && (s.origin === "builtin") !== (r.origin.type === "builtin")) return false;
  if (s.state && (s.state === "on") !== r.enabled) return false;
  if (s.q) {
    const t = s.q.toLowerCase();
    const hay = [r.title, r.id, r.logsource, ...r.techniques, r.origin.type === "sigma" ? r.origin.file : ""].join(" ").toLowerCase();
    if (!hay.includes(t)) return false;
  }
  return true;
}

export function AegisPage() {
  const search = useSearch({ from: "/_app/aegis" });
  const navigate = useNavigate({ from: "/aegis" });
  const set = (patch: Partial<AegisSearch>) => void navigate({ search: (s) => ({ ...s, ...patch }), replace: true });
  const { data, error, isPending } = useRules();
  const admin = hasRole(useUser(), "admin");
  const reload = useReloadRules();
  const now = useNow();
  const [showErrors, setShowErrors] = useState(false);

  const rows = useMemo(
    () =>
      (data?.rules ?? [])
        .filter((r) => matches(r, search))
        .sort((a, b) => b.stats.alerts_recent - a.stats.alerts_recent || levelRank(a.level) - levelRank(b.level)),
    [data, search],
  );
  const all = data?.rules ?? [];
  const on = all.filter((r) => r.enabled).length;
  const alerts = all.reduce((n, r) => n + r.stats.alerts_recent, 0);

  return (
    <>
      <PageHeader
        title="Aegis 룰"
        desc="어떤 룰이 켜져 있고, 잘 맞는가? Sigma 룰 파일과 내장 임계치 룰"
        actions={
          <>
            <Link to="/aegis/test" className="btn">
              룰 테스트
            </Link>
            {admin && (
              <button type="button" className="btn" onClick={() => reload.mutate()} disabled={reload.isPending} title={data?.dir}>
                {reload.isPending ? "읽는 중…" : "룰 다시 읽기"}
              </button>
            )}
          </>
        }
      />
      <Page>
        {reload.data && (
          <div className="rounded-ctl border border-success/30 bg-success-bg px-4 py-2.5 text-[13px] text-success">
            룰 파일 {reload.data.rules}개를 다시 읽었습니다{reload.data.errors.length ? ` · 오류 ${reload.data.errors.length}건` : ""}.
          </div>
        )}
        {reload.error && <ErrorBox error={reload.error} />}

        <div className="grid gap-3 sm:grid-cols-4">
          <Stat label="룰" value={all.length} />
          <Stat label="켜짐" value={on} sub={all.length ? `꺼짐 ${all.length - on}` : undefined} />
          <Stat label="최근 7일 알림" value={alerts} />
          <Stat
            label="불러오지 못한 룰"
            value={data?.errors.length ?? 0}
            warn={(data?.errors.length ?? 0) > 0}
            onClick={data?.errors.length ? () => setShowErrors((v) => !v) : undefined}
          />
        </div>

        {showErrors && data && data.errors.length > 0 && (
          <Card title="불러오지 못한 룰">
            <ul className="space-y-1.5 text-[13px]">
              {data.errors.map((e, i) => (
                <li key={i}>
                  <span className="font-mono text-fg-2">{e.file}</span> <span className="text-danger">{e.message}</span>
                </li>
              ))}
            </ul>
          </Card>
        )}

        <div className="flex flex-wrap items-center gap-3">
          <input
            className="ctl w-64"
            placeholder="룰 이름, id, ATT&CK, 파일"
            value={search.q ?? ""}
            onChange={(e) => set({ q: e.target.value || undefined })}
          />
          <select className="ctl" value={search.level ?? ""} onChange={(e) => set({ level: (e.target.value || undefined) as RuleLevel })} aria-label="수준">
            <option value="">수준 전체</option>
            {levels.map((l) => (
              <option key={l} value={l}>
                {levelKo[l]}
              </option>
            ))}
          </select>
          <select className="ctl" value={search.origin ?? ""} onChange={(e) => set({ origin: (e.target.value || undefined) as AegisSearch["origin"] })} aria-label="출처">
            <option value="">출처 전체</option>
            <option value="sigma">Sigma 파일</option>
            <option value="builtin">내장</option>
          </select>
          <select className="ctl" value={search.state ?? ""} onChange={(e) => set({ state: (e.target.value || undefined) as AegisSearch["state"] })} aria-label="상태">
            <option value="">켜짐·꺼짐</option>
            <option value="on">켜짐</option>
            <option value="off">꺼짐</option>
          </select>
          <span className="ml-auto text-[13px] text-muted">
            <b className="num text-fg-2">{rows.length}</b>개
          </span>
        </div>

        <Card bodyClass="">
          {isPending ? (
            <Loading />
          ) : error && !data ? (
            <div className="p-4">
              <ErrorBox error={error} />
            </div>
          ) : rows.length === 0 ? (
            <Empty title="조건에 맞는 룰이 없습니다" />
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-[13px]">
                <thead>
                  <tr>
                    <th className="th">룰</th>
                    <th className="th">수준</th>
                    <th className="th">종류</th>
                    <th className="th">ATT&amp;CK</th>
                    <th className="th text-right">7일 알림</th>
                    <th className="th">마지막 알림</th>
                    <th className="th">오탐률 (30일)</th>
                    <th className="th">켜짐</th>
                  </tr>
                </thead>
                <tbody>
                  {rows.map((r) => {
                    const fp = fpRate(r);
                    return (
                      <tr
                        key={r.id}
                        className={`cursor-pointer hover:bg-surface-2 ${r.enabled ? "" : "opacity-60"}`}
                        onClick={() => void navigate({ to: "/aegis/rules/$ruleId", params: { ruleId: r.id } })}
                      >
                        <td className="td">
                          <Link
                            to="/aegis/rules/$ruleId"
                            params={{ ruleId: r.id }}
                            className="font-medium text-fg hover:text-accent"
                            onClick={(e) => e.stopPropagation()}
                          >
                            {r.title}
                          </Link>
                          <div className="mt-0.5 text-[11.5px] text-faint">
                            {originKo(r)} · <span className="font-mono">{r.origin.type === "sigma" ? r.origin.file : r.id}</span>
                          </div>
                        </td>
                        <td className="td">
                          <LevelText level={r.level} />
                        </td>
                        <td className="td text-muted">{kindKo[r.kind]}</td>
                        <td className="td font-mono text-[12px] text-fg-2">{r.techniques.join(", ") || <span className="text-faint">—</span>}</td>
                        <td className="td num text-right">{r.stats.alerts_recent ? fmtNum(r.stats.alerts_recent) : <span className="text-faint">0</span>}</td>
                        <td className="td whitespace-nowrap text-muted" title={r.stats.last_alert ? dateTime(r.stats.last_alert) : undefined}>
                          {r.stats.last_alert ? ago(r.stats.last_alert, now) : <span className="text-faint">없음</span>}
                        </td>
                        <td className="td">
                          {fp ? (
                            <span className="inline-flex items-center gap-2" title={`종료된 이벤트 ${r.stats.closed_events}건 중 오탐 ${r.stats.false_positives}건`}>
                              <span className="h-1.5 w-16 overflow-hidden rounded-full bg-surface-2">
                                <span className={`block h-full ${fp.pct >= 50 ? "bg-danger" : "bg-gold"}`} style={{ width: `${Math.max(fp.pct, 3)}%` }} />
                              </span>
                              <span className="num">{fp.pct}%</span>
                              <span className="text-[11.5px] text-faint">{fp.text}</span>
                            </span>
                          ) : (
                            <span className="text-faint">판정 없음</span>
                          )}
                        </td>
                        <td className="td">
                          <RuleSwitch rule={r} />
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </Card>
        <p className="text-[12px] text-faint">
          오탐률은 이 룰의 알림이 들어간 이벤트 중 분석가가 종료한 것에서 "오탐"으로 판정한 비율입니다. 룰 파일은{" "}
          <span className="font-mono">{data?.dir ?? "rules/sigma"}</span>에 있습니다.
        </p>
      </Page>
    </>
  );
}

function Stat({ label, value, sub, warn, onClick }: { label: string; value: number; sub?: string; warn?: boolean; onClick?: () => void }) {
  const body = (
    <>
      <div className="text-xs text-muted">{label}</div>
      <div className={`num mt-1 text-[22px] font-bold ${warn ? "text-danger" : "text-fg"}`}>{fmtNum(value)}</div>
      {sub && <div className="text-[12px] text-faint">{sub}</div>}
    </>
  );
  return onClick ? (
    <button type="button" onClick={onClick} className="card px-4 py-3 text-left hover:bg-surface-2">
      {body}
    </button>
  ) : (
    <div className="card px-4 py-3">{body}</div>
  );
}
