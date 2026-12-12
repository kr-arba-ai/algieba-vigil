// Small pieces shared by the 취약점 page and the event's 관련 취약점 card.

import type { HostVuln } from "../../api/types";

/** CVSS -> label and color (FIRST qualitative scale). */
export function cvssTone(cvss: number | null): { label: string; cls: string } {
  if (cvss == null) return { label: "점수 없음", cls: "bg-surface-2 text-muted" };
  if (cvss >= 9) return { label: "치명", cls: "bg-danger-bg text-danger" };
  if (cvss >= 7) return { label: "높음", cls: "bg-warning-bg text-warning" };
  if (cvss >= 4) return { label: "중간", cls: "bg-yellow-bg text-yellow" };
  return { label: "낮음", cls: "bg-surface-2 text-muted" };
}

export const priorityKo: Record<string, string> = {
  negligible: "무시 가능",
  low: "낮음",
  medium: "중간",
  high: "높음",
  critical: "치명",
};

/** "9.8 치명", or the distribution priority when there is no CVSS. */
export function CvssChip({ v }: { v: Pick<HostVuln, "cvss" | "priority"> }) {
  const t = cvssTone(v.cvss);
  return (
    <span
      className={`inline-flex h-6 items-center gap-1 rounded-md px-2 text-xs font-semibold whitespace-nowrap ${t.cls}`}
      title={v.priority ? `배포판 우선순위: ${priorityKo[v.priority] ?? v.priority}` : undefined}
    >
      {v.cvss != null ? (
        <>
          <span className="num">{v.cvss.toFixed(1)}</span>
          {t.label}
        </>
      ) : (
        <span className="font-medium">{v.priority ? (priorityKo[v.priority] ?? v.priority) : "–"}</span>
      )}
    </span>
  );
}

export function KevBadge({ v }: { v: Pick<HostVuln, "kev" | "ransomware"> }) {
  if (!v.kev) return null;
  return (
    <span
      className="rounded-full border border-danger/40 bg-danger-soft px-2 py-px text-[11px] font-semibold whitespace-nowrap text-danger"
      title="CISA KEV: 실제 공격에 악용된 것으로 확인된 취약점"
    >
      KEV{v.ransomware ? " · 랜섬웨어" : ""}
    </span>
  );
}

/** "12.3%" (EPSS: chance of exploitation in the next 30 days). */
export function epssText(epss: number | null): string {
  if (epss == null) return "–";
  const p = epss * 100;
  return p >= 10 ? `${p.toFixed(0)}%` : p >= 1 ? `${p.toFixed(1)}%` : `${p.toFixed(2)}%`;
}

export function CveLink({ v }: { v: Pick<HostVuln, "cve" | "advisory_id"> }) {
  const id = v.cve ?? v.advisory_id;
  const href = v.cve ? `https://www.cve.org/CVERecord?id=${v.cve}` : `https://osv.dev/vulnerability/${v.advisory_id}`;
  return (
    <a href={href} target="_blank" rel="noreferrer" className="font-mono text-[12.5px] whitespace-nowrap text-accent hover:underline">
      {id}
    </a>
  );
}

/** "1:9.6p1-3ubuntu13.4로 업데이트" or "수정 버전 없음". */
export function FixText({ v }: { v: Pick<HostVuln, "fixed_version"> }) {
  return v.fixed_version ? (
    <span className="text-success">
      <span className="font-mono text-[11.5px]">{v.fixed_version}</span> 로 업데이트
    </span>
  ) : (
    <span className="text-faint">수정 버전 없음</span>
  );
}

export const whyKo: Record<string, string> = {
  cve: "알림이 노린 CVE",
  service: "공격받은 서비스",
  kev: "실제 악용 중 (KEV)",
  top: "심각도 높음",
};

export const whyTone: Record<string, string> = {
  cve: "border-danger/40 bg-danger-soft text-danger",
  service: "border-warning/40 bg-warning-bg text-warning",
  kev: "border-danger/40 bg-danger-soft text-danger",
  top: "border-line-strong bg-surface-2 text-muted",
};

/** Advisory summary without OpenSSL's "Issue summary:" lead-in (older cache rows). */
export const summaryText = (s: string) => s.replace(/^Issue summary:\s*/, "");
