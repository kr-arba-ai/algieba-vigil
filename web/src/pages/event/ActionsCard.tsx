// Response actions for one event (SOAR). Hidden when there are none.

import { useActions } from "../../api/queries";
import type { EventDetail } from "../../api/types";
import { Card } from "../../components/States";
import { ActionItem } from "../soar/ActionItem";

export function ActionsCard({ ev }: { ev: EventDetail }) {
  const { data } = useActions(ev.id);
  const actions = data?.actions ?? [];
  if (actions.length === 0) return null;
  const pending = actions.filter((a) => a.status === "proposed").length;
  return (
    <Card title={<>대응 조치 {pending > 0 && <span className="ml-1.5 rounded-full bg-warning-bg px-2 text-[11.5px] text-warning">승인 대기 {pending}</span>}</>}>
      <ul className="space-y-4 divide-line">
        {actions.map((a) => (
          <li key={a.id}>
            <ActionItem a={a} showEvent={false} />
          </li>
        ))}
      </ul>
    </Card>
  );
}
