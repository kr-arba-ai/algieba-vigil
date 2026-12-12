// 관련 취약점: vulnerabilities of the hosts this event touches. Related ones
// first (the CVE an alert names, the attacked service's packages), then
// KEV, then a few of the worst others. Hidden when no host of the event
// reported a package inventory.

import { Link } from "@tanstack/react-router";
import { useEventVulns } from "../../api/queries";
import type { EventDetail } from "../../api/types";
import { Card, ErrorBox, Loading } from "../../components/States";
import { fmtNum } from "../../lib/format";
import { CveLink, CvssChip, epssText, FixText, KevBadge, summaryText, whyKo, whyTone } from "../vulns/parts";

export function VulnsCard({ ev }: { ev: EventDetail }) {
  const { data, error, isPending } = useEventVulns(ev.id);
  if (isPending)
    return (
      <Card title="관련 취약점">
        <Loading />
      </Card>
    );
  if (error && !data)
    return (
      <Card title="관련 취약점">
        <ErrorBox error={error} />
      </Card>
    );
  if (!data || data.hosts.length === 0) return null;

  const onHost = new Set(data.items.map((i) => i.cve));
  const related = data.items.filter((i) => i.why === "cve" || i.why === "service").length;

  return (
    <Card
      title={
        <>
          관련 취약점 <span className="num ml-1 text-muted">{related}</span>
          <span className="ml-2 text-xs font-normal text-muted">
            위험도 취약점 항목 <b className="num text-fg-2">{ev.risk.vulnerability}</b>/10
          </span>
        </>
      }
      actions={
        <span className="flex gap-3">
          {data.hosts.map((h) => (
            <Link key={h.agent_id} to="/vulns" search={{ host: h.hostname }} className="text-xs font-medium text-accent hover:underline">
              {h.hostname} 전체 {fmtNum(h.total)}건
            </Link>
          ))}
        </span>
      }
      bodyClass=""
    >
      {data.alert_cves.length > 0 && (
        <div className="mx-4 mt-4 rounded-ctl bg-surface-2 px-3 py-2.5 text-[13px]">
          알림이 노린 CVE:{" "}
          {data.alert_cves.map((c) => (
            <span key={c} className="mr-2 font-mono">
              {c}{" "}
              {onHost.has(c) ? (
                <b className="font-sans text-danger">호스트에 있음</b>
              ) : (
                <span className="font-sans text-success">호스트에 없음</span>
              )}
            </span>
          ))}
        </div>
      )}
      {data.items.length === 0 ? (
        <p className="px-5 py-4 text-[13px] text-muted">이 이벤트와 관련된 취약점이나 KEV·고위험 취약점이 없습니다.</p>
      ) : (
        <ul>
          {data.items.map((v) => (
            <li key={`${v.agent_id}/${v.package}/${v.advisory_id}`} className="flex gap-3 border-b border-line px-5 py-3 last:border-b-0">
              <span className="flex w-[4.75rem] shrink-0 flex-col items-start gap-1">
                <CvssChip v={v} />
                <KevBadge v={v} />
              </span>
              <div className="min-w-0 flex-1">
                <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
                  <CveLink v={v} />
                  <span className={`rounded-full border px-2 py-px text-[11px] whitespace-nowrap ${whyTone[v.why]}`}>{whyKo[v.why]}</span>
                  <span className="text-xs text-faint" title="30일 안에 악용될 확률 (FIRST EPSS)">
                    EPSS {epssText(v.epss)}
                  </span>
                </div>
                <div className="mt-0.5 truncate text-[12.5px] text-fg-2" title={v.summary}>
                  {summaryText(v.summary)}
                </div>
                <div className="mt-0.5 text-[11.5px] text-muted">
                  {v.hostname} · <span className="font-mono">{v.package}</span> <span className="font-mono text-faint">{v.version}</span> ·{" "}
                  <FixText v={v} />
                </div>
              </div>
            </li>
          ))}
        </ul>
      )}
    </Card>
  );
}
