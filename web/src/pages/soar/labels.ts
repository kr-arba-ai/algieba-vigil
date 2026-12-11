// Korean labels and colors for SOAR action states.

import type { ActionStatus } from "../../api/types";

export const actionStatusKo: Record<ActionStatus, string> = {
  proposed: "승인 대기",
  declined: "거절",
  approved: "실행 대기",
  sent: "실행 중",
  succeeded: "완료",
  failed: "실패",
  rejected: "에이전트 거부",
  expired: "만료",
};

export const actionStatusTone: Record<ActionStatus, string> = {
  proposed: "border-warning/40 bg-warning-bg text-warning",
  declined: "border-line-strong bg-surface-2 text-muted",
  approved: "border-info/40 bg-info-bg text-info",
  sent: "border-info/40 bg-info-bg text-info",
  succeeded: "border-success/40 bg-success-bg text-success",
  failed: "border-danger/40 bg-danger-soft text-danger",
  rejected: "border-danger/40 bg-danger-soft text-danger",
  expired: "border-line-strong bg-surface-2 text-muted",
};

/** Seconds -> "1시간", "30분", "1시간 20분". */
export function durationKo(secs: number): string {
  if (secs >= 86_400 && secs % 86_400 === 0) return `${secs / 86_400}일`;
  const h = Math.floor(secs / 3600);
  const m = Math.floor((secs % 3600) / 60);
  if (h && m) return `${h}시간 ${m}분`;
  if (h) return `${h}시간`;
  if (m) return `${m}분`;
  return `${secs}초`;
}

/** Time left until `until`, e.g. "52분 남음". */
export function leftKo(until: string, now: number): string {
  const secs = Math.max(0, Math.round((new Date(until).getTime() - now) / 1000));
  if (secs < 60) return "곧 해제";
  return `${durationKo(Math.ceil(secs / 60) * 60)} 남음`;
}
