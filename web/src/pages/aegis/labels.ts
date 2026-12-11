// Korean labels and small helpers for the Aegis screens.

import type { MatchReason, RuleKind, RuleRow } from "../../api/types";

export const kindKo: Record<RuleKind, string> = {
  single: "단일",
  threshold: "임계치",
  sequence: "순서",
  ai_schedule: "AI 감시",
};

export const reasonKo: Record<MatchReason, string> = {
  matched: "맞음",
  field_absent: "필드 없음",
  value_mismatch: "값이 다름",
  case_mismatch: "대소문자만 다름",
  existence: "존재 조건 불충족",
  no_keyword_match: "키워드 없음",
  budget_exhausted: "계산 한도 초과",
};

export const matcherKo: Record<string, string> = {
  exact: "같음",
  one_of: "중 하나",
  contains: "포함",
  starts_with: "시작",
  ends_with: "끝",
  regex: "정규식",
  cidr: "CIDR",
  exists: "존재",
  keyword: "키워드",
};

export const originKo = (r: RuleRow) => (r.origin.type === "builtin" ? "내장" : "Sigma");

/** "3/10 (30%)" or null while no event has been closed. */
export function fpRate(r: RuleRow): { pct: number; text: string } | null {
  const { closed_events: closed, false_positives: fp } = r.stats;
  if (closed === 0) return null;
  const pct = Math.round((fp / closed) * 100);
  return { pct, text: `${fp}/${closed}` };
}

export const attackUrl = (t: string) => `https://attack.mitre.org/techniques/${t.replace(".", "/")}/`;
