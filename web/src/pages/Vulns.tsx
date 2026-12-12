// 취약점 (CVE): which known vulnerabilities the hosts' packages have, and
// which of them the current events touch. Vulnerabilities tied to an open
// event come first, then KEV, then CVSS (the server sorts).

import { Link, useNavigate, useSearch } from "@tanstack/react-router";
import { useMemo, useState } from "react";
import { useActions, useRescanVulns, useVulns } from "../api/queries";
import type { VulnHost, VulnRow } from "../api/types";
import { StatusBadge } from "../components/Chips";
import { Page, PageHeader } from "../components/Layout";
import { Card, Empty, ErrorBox, Loading } from "../components/States";
import { ago, evtId, fmtNum } from "../lib/format";
import { hasRole, useUser } from "../lib/session";
import { useNow } from "../lib/useNow";
import { leftKo } from "./soar/labels";
import { byEvent, type EventSoar } from "./soar/summary";
import { CveLink, CvssChip, epssText, FixText, KevBadge, summaryText, whyKo } from "./vulns/parts";

const PAGE = 100;

type Sev = "" | "critical" | "high" | "medium";
const sevMin: Record<Exclude<Sev, "">, number> = { critical: 9, high: 7, medium: 4 };

interface Filters {
  sev: Sev;
  kev: boolean;
  linked: "" | "any" | "open";
  fixable: boolean;
  text: string;
}

function keep(v: VulnRow, host: string | undefined, f: Filters): boolean {
  if (host && v.hostname !== host) return false;
  if (f.sev && (v.cvss ?? 0) < sevMin[f.sev]) return false;
  if (f.kev && !v.kev) return false;
  if (f.linked === "any" && v.events.length === 0) return false;
  if (f.linked === "open" && !v.events.some((e) => e.open)) return false;
  if (f.fixable && !v.fixed_version) return false;
  if (f.text) {
    const t = f.text.toLowerCase();
    if (!v.package.toLowerCase().includes(t) && !(v.cve ?? v.advisory_id).toLowerCase().includes(t) && !v.summary.toLowerCase().includes(t))
      return false;
  }
  return true;
}

export function VulnsPage() {
  const { host } = useSearch({ from: "/_app/vulns" });
  const navigate = useNavigate({ from: "/vulns" });
  const { data, error, isPending } = useVulns();
  const actions = useActions();
  const rescan = useRescanVulns();
  const analyst = hasRole(useUser(), "analyst");
  const now = useNow();
  const [f, setF] = useState<Filters>({ sev: "", kev: false, linked: "", fixable: false, text: "" });
  const [shown, setShown] = useState(PAGE);

  const soar = useMemo(() => byEvent(actions.data?.actions ?? [], now), [actions.data, now]);
  const all = useMemo(() => data?.vulns ?? [], [data]);
  const rows = useMemo(() => all.filter((v) => keep(v, host, { ...f, text: f.text.trim() })), [all, host, f]);
  const scope = host ? all.filter((v) => v.hostname === host) : all;
  const set = (patch: Partial<Filters>) => {
    setF((x) => ({ ...x, ...patch }));
    setShown(PAGE);
  };

  return (
    <>
      <PageHeader
        title="취약점 (CVE)"
        desc="공격받는 호스트에 실제로 악용되는 취약점이 있는가? 에이전트가 보낸 패키지 목록을 OSV·CISA KEV·EPSS와 맞춰 봅니다"
        actions={
          analyst && (
            <button type="button" className="btn" onClick={() => rescan.mutate()} disabled={rescan.isPending || data?.online === false}>
              {rescan.isSuccess ? "조회 시작됨" : "지금 다시 조회"}
            </button>
          )
        }
      />
      <Page>
        {data && !data.online && (
          <div className="rounded-ctl border border-warning/30 bg-warning-bg px-4 py-2.5 text-[13px] text-warning">
            온라인 조회가 꺼져 있습니다 (<code>VIGIL_VULN_ONLINE=0</code>). 패키지 목록은 받지만 취약점은 새로 찾지 않습니다.
          </div>
        )}
        {rescan.error && <ErrorBox error={rescan.error} />}
        {isPending ? (
          <Loading />
        ) : error && !data ? (
          <ErrorBox error={error} />
        ) : !data || data.hosts.length === 0 ? (
          <Card>
            <Empty title="패키지 목록을 보낸 호스트가 없습니다">
              Linux 에이전트(dpkg)가 6시간마다 설치 패키지를 보냅니다. agent.toml의 <code>[inventory] enabled</code>가 꺼져 있지 않은지
              확인하세요.
            </Empty>
          </Card>
        ) : (
          <>
            <div className="grid gap-3 sm:grid-cols-5">
              <Stat label="취약점" value={scope.length} />
              <Stat label="실제 악용 중 (KEV)" value={scope.filter((v) => v.kev).length} warn />
              <Stat label="치명 (CVSS 9.0+)" value={scope.filter((v) => (v.cvss ?? 0) >= 9).length} warn />
              <Stat label="열린 이벤트와 연결" value={scope.filter((v) => v.events.some((e) => e.open)).length} warn />
              <Stat label="업데이트로 해결 가능" value={scope.filter((v) => v.fixed_version).length} />
            </div>

            <Hosts hosts={data.hosts} now={now} selected={host} onPick={(h) => void navigate({ search: { host: h } })} />

            <div className="flex flex-wrap items-center gap-3">
              <select className="ctl" value={f.sev} onChange={(e) => set({ sev: e.target.value as Sev })} aria-label="심각도">
                <option value="">심각도 전체</option>
                <option value="critical">치명 (9.0+)</option>
                <option value="high">높음 이상 (7.0+)</option>
                <option value="medium">중간 이상 (4.0+)</option>
              </select>
              <select
                className="ctl"
                value={f.linked}
                onChange={(e) => set({ linked: e.target.value as Filters["linked"] })}
                aria-label="이벤트 연결"
              >
                <option value="">이벤트 연결 전체</option>
                <option value="any">이벤트 있음</option>
                <option value="open">열린 이벤트만</option>
              </select>
              <Toggle on={f.kev} onClick={() => set({ kev: !f.kev })}>
                KEV만
              </Toggle>
              <Toggle on={f.fixable} onClick={() => set({ fixable: !f.fixable })}>
                해결 가능만
              </Toggle>
              <input className="ctl w-60" placeholder="패키지, CVE, 설명" value={f.text} onChange={(e) => set({ text: e.target.value })} />
              {host && (
                <span className="inline-flex h-8 items-center gap-1.5 rounded-full border border-accent/40 bg-accent-soft pr-1 pl-3 text-[13px] text-accent">
                  호스트: {host}
                  <button
                    type="button"
                    onClick={() => void navigate({ search: {} })}
                    className="grid size-6 place-items-center rounded-full hover:bg-accent/15"
                    aria-label="필터 해제"
                  >
                    ×
                  </button>
                </span>
              )}
              <span className="ml-auto text-[13px] text-muted">
                <b className="num text-fg-2">{fmtNum(rows.length)}</b>건
              </span>
            </div>

            <Card bodyClass="">
              {rows.length === 0 ? (
                <Empty title="조건에 맞는 취약점이 없습니다">필터를 바꾸거나 해제해 보세요.</Empty>
              ) : (
                <div className="overflow-x-auto">
                  <table className="w-full text-[13px]">
                    <thead>
                      <tr>
                        <th className="th">심각도</th>
                        <th className="th">CVE</th>
                        <th className="th">호스트 · 패키지</th>
                        <th className="th" title="30일 안에 악용될 확률 (FIRST EPSS)">
                          EPSS
                        </th>
                        <th className="th">관련 이벤트 · 처리 상황</th>
                      </tr>
                    </thead>
                    <tbody>
                      {rows.slice(0, shown).map((v) => (
                        <Row key={`${v.agent_id}/${v.package}/${v.advisory_id}`} v={v} soar={soar} now={now} />
                      ))}
                    </tbody>
                  </table>
                  {rows.length > shown && (
                    <div className="border-t border-line p-3 text-center">
                      <button type="button" className="btn" onClick={() => setShown((n) => n + PAGE)}>
                        더 보기 ({fmtNum(rows.length - shown)}건 남음)
                      </button>
                    </div>
                  )}
                </div>
              )}
            </Card>
          </>
        )}
      </Page>
    </>
  );
}

function Row({ v, soar, now }: { v: VulnRow; soar: Map<number, EventSoar>; now: number }) {
  // Tied only to closed events: handled, but the package is still vulnerable.
  const handled = v.events.length > 0 && !v.events.some((e) => e.open);
  return (
    <tr className={`align-top hover:bg-surface-2 ${handled ? "opacity-70" : ""}`}>
      <td className="td">
        <div className="flex flex-col items-start gap-1">
          <CvssChip v={v} />
          <KevBadge v={v} />
        </div>
      </td>
      <td className="td max-w-[420px]">
        <CveLink v={v} />
        <div className="mt-0.5 text-[12.5px] text-fg-2">{summaryText(v.summary)}</div>
      </td>
      <td className="td">
        <div className="font-medium">{v.hostname}</div>
        <div className="font-mono text-[12px] text-fg-2">
          {v.package} <span className="text-faint">{v.version}</span>
        </div>
        <div className="text-[11.5px]">
          <FixText v={v} />
        </div>
      </td>
      <td className="td num whitespace-nowrap text-muted">{epssText(v.epss)}</td>
      <td className="td">
        {v.events.length === 0 ? (
          <span className="text-faint">—</span>
        ) : (
          <div className="flex flex-col gap-1.5">
            {v.events.slice(0, 2).map((e) => {
              const s = soar.get(e.id);
              return (
                <div key={e.id} className="flex flex-wrap items-center gap-1.5">
                  <Link to="/events/$eventId" params={{ eventId: evtId(e.id) }} className="font-mono text-accent hover:underline">
                    {evtId(e.id)}
                  </Link>
                  <StatusBadge status={e.status} />
                  <span className="text-xs text-muted">{e.owner ?? <span className="text-warning">미배정</span>}</span>
                  <span className="text-[11.5px] text-faint">· {whyKo[e.why]}</span>
                  {s?.until && <span className="text-[11.5px] text-danger">· 차단 중 {leftKo(s.until, now)}</span>}
                </div>
              );
            })}
            {v.events.length > 2 && <span className="text-xs text-faint">외 {v.events.length - 2}건</span>}
            {handled && <span className="text-[11.5px] text-faint">처리 완료 · 패키지는 아직 취약</span>}
          </div>
        )}
      </td>
    </tr>
  );
}

function Hosts({ hosts, now, selected, onPick }: { hosts: VulnHost[]; now: number; selected?: string; onPick: (h: string) => void }) {
  return (
    <Card title="호스트" bodyClass="">
      <div className="overflow-x-auto">
        <table className="w-full text-[13px]">
          <thead>
            <tr>
              <th className="th">호스트</th>
              <th className="th">OS</th>
              <th className="th">패키지</th>
              <th className="th">취약점</th>
              <th className="th">KEV</th>
              <th className="th">치명</th>
              <th className="th">열린 이벤트와 연결</th>
              <th className="th">마지막 조회</th>
            </tr>
          </thead>
          <tbody>
            {hosts.map((h) => (
              <tr key={h.agent_id} className={`hover:bg-surface-2 ${selected === h.hostname ? "bg-accent-soft" : ""}`}>
                <td className="td">
                  <button type="button" onClick={() => onPick(h.hostname)} className="font-medium text-accent hover:underline">
                    {h.hostname}
                  </button>
                </td>
                <td className="td text-muted">
                  {h.os_id} {h.os_version}
                </td>
                <td className="td num">{fmtNum(h.package_count)}</td>
                <td className="td num font-semibold">{fmtNum(h.total)}</td>
                <td className={`td num ${h.kev ? "font-semibold text-danger" : "text-faint"}`}>{h.kev}</td>
                <td className={`td num ${h.critical ? "font-semibold text-danger" : "text-faint"}`}>{h.critical}</td>
                <td className={`td num ${h.under_attack ? "font-semibold text-warning" : "text-faint"}`}>{h.under_attack}</td>
                <td className="td text-muted">
                  {h.scan_error ? (
                    <span className="text-danger" title={h.scan_error}>
                      실패: {h.scan_error}
                    </span>
                  ) : h.scanned_at ? (
                    ago(h.scanned_at, now)
                  ) : (
                    "조회 중…"
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </Card>
  );
}

function Toggle({ on, onClick, children }: { on: boolean; onClick: () => void; children: React.ReactNode }) {
  return (
    <button
      type="button"
      onClick={onClick}
      aria-pressed={on}
      className={`ctl ${on ? "border-accent/40 bg-accent-soft font-semibold text-accent" : "text-muted"}`}
    >
      {children}
    </button>
  );
}

function Stat({ label, value, warn }: { label: string; value: number; warn?: boolean }) {
  return (
    <div className="card px-4 py-3">
      <div className="text-xs text-muted">{label}</div>
      <div className={`num mt-1 text-[22px] font-bold ${warn && value > 0 ? "text-warning" : "text-fg"}`}>{fmtNum(value)}</div>
    </div>
  );
}
