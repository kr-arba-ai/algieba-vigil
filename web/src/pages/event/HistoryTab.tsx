import type { ActivityKind, EventDetail } from "../../api/types";
import { Card, Empty } from "../../components/States";
import { activityKo, dateTime } from "../../lib/format";

const dot: Record<ActivityKind, string> = {
  created: "bg-info",
  alert_added: "bg-warning",
  status_changed: "bg-accent",
  assigned: "bg-accent",
  note: "bg-faint",
  playbook_step: "bg-info",
  ai_analysis: "bg-gold",
  enriched: "bg-danger",
  closed: "bg-success",
};

export function HistoryTab({ ev }: { ev: EventDetail }) {
  if (ev.activities.length === 0) return <Empty title="이력이 없습니다" />;
  const items = [...ev.activities].reverse();
  return (
    <Card>
      <ol className="relative ml-1.5 border-l border-line">
        {items.map((a, i) => (
          <li key={`${a.at}-${i}`} className="relative pb-5 pl-6 last:pb-0">
            <span className={`absolute top-1.5 -left-[5px] size-2.5 rounded-full ring-4 ring-surface ${dot[a.kind]}`} />
            <div className="flex flex-wrap items-baseline gap-x-2 text-xs text-muted">
              <span className="font-semibold text-fg-2">{activityKo[a.kind]}</span>
              <span>{a.actor}</span>
              <span className="num">{dateTime(a.at)}</span>
            </div>
            <p className="mt-0.5 text-[13.5px] whitespace-pre-wrap text-fg">{a.message}</p>
          </li>
        ))}
      </ol>
    </Card>
  );
}
