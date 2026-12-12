// Small labels: risk score, event status, rule level.

import type { EventStatus, Resolution, RuleLevel } from "../api/types";
import { levelKo, resolutionKo, type Severity, severityKo, severityOf, statusKo } from "../lib/format";

const sevClass: Record<Severity, string> = {
  critical: "bg-danger-bg text-danger",
  high: "bg-warning-bg text-warning",
  medium: "bg-yellow-bg text-yellow",
  low: "bg-surface-2 text-muted",
};

/** "62 높음" */
export function RiskChip({ score }: { score: number }) {
  const sev = severityOf(score);
  return (
    <span className={`inline-flex h-6 shrink-0 items-center gap-1 rounded-md px-2 text-xs font-semibold whitespace-nowrap ${sevClass[sev]}`}>
      <span className="num">{score}</span>
      {severityKo[sev]}
    </span>
  );
}

export function SeverityDot({ sev }: { sev: Severity }) {
  const c = { critical: "bg-danger", high: "bg-warning", medium: "bg-yellow", low: "bg-faint" }[sev];
  return <span className={`inline-block size-2 rounded-full ${c}`} />;
}

const statusClass: Record<EventStatus, string> = {
  new: "border-info/40 text-info",
  investigating: "border-accent/50 text-accent",
  awaiting_approval: "border-warning/50 text-warning",
  closed: "border-line-strong text-faint",
};

export function StatusBadge({ status, resolution }: { status: EventStatus; resolution?: Resolution }) {
  return (
    <span className={`inline-flex h-6 items-center rounded-md border px-2 text-xs font-medium whitespace-nowrap ${statusClass[status]}`}>
      {statusKo[status]}
      {status === "closed" && resolution ? ` · ${resolutionKo[resolution]}` : ""}
    </span>
  );
}

const levelClass: Record<RuleLevel, string> = {
  critical: "text-danger",
  high: "text-warning",
  medium: "text-yellow",
  low: "text-muted",
  informational: "text-faint",
};

export function LevelText({ level }: { level: RuleLevel }) {
  return <span className={`text-xs font-semibold ${levelClass[level]}`}>{levelKo[level]}</span>;
}
