// Display helpers: times, severity, Korean labels.

import type { ActivityKind, EventStatus, Resolution, RuleLevel, Verdict } from "../api/types";

const pad = (n: number) => String(n).padStart(2, "0");

/** "14:08:21" */
export function hms(t: string | number | Date): string {
  const d = new Date(t);
  return `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}

/** "12-11 14:08:21", with the year only when it is not this year. */
export function dateTime(t: string): string {
  const d = new Date(t);
  const y = d.getFullYear() === new Date().getFullYear() ? "" : `${d.getFullYear()}-`;
  return `${y}${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${hms(d)}`;
}

/** "3분 전" */
export function ago(t: string | number, now = Date.now()): string {
  const s = Math.max(0, Math.round((now - new Date(t).getTime()) / 1000));
  if (s < 60) return `${s}초 전`;
  if (s < 3600) return `${Math.floor(s / 60)}분 전`;
  if (s < 86400) return `${Math.floor(s / 3600)}시간 전`;
  return `${Math.floor(s / 86400)}일 전`;
}

/** "4분 12초" */
export function span(from: string, to: string): string {
  const s = Math.max(0, Math.round((new Date(to).getTime() - new Date(from).getTime()) / 1000));
  if (s < 60) return `${s}초`;
  if (s < 3600) return `${Math.floor(s / 60)}분 ${s % 60}초`;
  return `${Math.floor(s / 3600)}시간 ${Math.floor((s % 3600) / 60)}분`;
}

export const evtId = (id: number) => `EVT-${String(id).padStart(4, "0")}`;

/** Accepts "EVT-0001" or "1". */
export function parseEvtId(s: string): number | null {
  const m = /^(?:EVT-)?0*(\d+)$/i.exec(s.trim());
  return m ? Number(m[1]) : null;
}

export type Severity = "critical" | "high" | "medium" | "low";

/** Same scale as vigil-common risk.rs: 80+ 치명, 60+ 높음, 30+ 중간. */
export function severityOf(score: number): Severity {
  if (score >= 80) return "critical";
  if (score >= 60) return "high";
  if (score >= 30) return "medium";
  return "low";
}

export const severityKo: Record<Severity, string> = { critical: "치명", high: "높음", medium: "중간", low: "낮음" };
export const severities: Severity[] = ["critical", "high", "medium", "low"];

export const statusKo: Record<EventStatus, string> = {
  new: "신규",
  investigating: "조사 중",
  awaiting_approval: "승인 대기",
  closed: "종료",
};
export const statuses: EventStatus[] = ["new", "investigating", "awaiting_approval", "closed"];

export const resolutionKo: Record<Resolution, string> = {
  true_positive: "정탐",
  false_positive: "오탐",
  benign: "정상 활동",
  duplicate: "중복",
};

export const levelKo: Record<RuleLevel, string> = {
  informational: "정보",
  low: "낮음",
  medium: "중간",
  high: "높음",
  critical: "치명",
};

export const activityKo: Record<ActivityKind, string> = {
  created: "생성",
  alert_added: "알림 추가",
  status_changed: "상태 변경",
  assigned: "담당자",
  note: "메모",
  playbook_step: "플레이북",
  ai_analysis: "AI 분석",
  enriched: "위험도 보강",
  closed: "종료",
};

export const verdictKo: Record<Verdict, string> = { malicious: "악성", suspicious: "의심", benign: "정상" };

export const datasetKo: Record<string, string> = {
  "linux.auth": "Linux 인증",
  "windows.eventlog": "Windows 이벤트",
  "suricata.eve": "Suricata",
};

export const fmtNum = (n: number) => n.toLocaleString("ko-KR");
