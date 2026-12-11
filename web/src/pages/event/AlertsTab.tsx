import type { EventDetail } from "../../api/types";
import { LevelText } from "../../components/Chips";
import { Card, Empty } from "../../components/States";
import { dateTime } from "../../lib/format";

const kindKo = { single: "단일", threshold: "임계치", sequence: "순서", ai_schedule: "AI 감시" } as const;

export function AlertsTab({ ev }: { ev: EventDetail }) {
  if (ev.alerts.length === 0) return <Empty title="알림이 없습니다" />;
  return (
    <Card bodyClass="overflow-x-auto">
      <table className="w-full text-[13px]">
        <thead>
          <tr>
            <th className="th">탐지 시각</th>
            <th className="th">룰</th>
            <th className="th">수준</th>
            <th className="th">종류</th>
            <th className="th">ATT&amp;CK</th>
            <th className="th">근거 로그</th>
            <th className="th">기간</th>
          </tr>
        </thead>
        <tbody>
          {ev.alerts.map((a) => (
            <tr key={a.id} className="hover:bg-surface-2">
              <td className="td num whitespace-nowrap">{dateTime(a.detected_at)}</td>
              <td className="td">
                <div className="font-medium text-fg">{a.rule.title}</div>
                <div className="font-mono text-[11px] text-faint">{a.rule.id}</div>
              </td>
              <td className="td"><LevelText level={a.rule.level} /></td>
              <td className="td text-muted">{kindKo[a.rule.kind]}</td>
              <td className="td font-mono text-[12px]">{a.rule.techniques?.join(", ") || <span className="text-faint">–</span>}</td>
              <td className="td num">{a.log_ids.length}</td>
              <td className="td num whitespace-nowrap text-muted">
                {dateTime(a.first_seen)}
                {a.first_seen !== a.last_seen && <> ~ {dateTime(a.last_seen).slice(6)}</>}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </Card>
  );
}
