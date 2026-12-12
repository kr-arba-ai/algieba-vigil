// 보안 개요 → 대응 조치 (SOAR): proposals waiting for approval, blocks in
// force and recent failures, so nobody has to open the SOAR page to notice.

import { Link } from "@tanstack/react-router";
import { useActions } from "../../api/queries";
import { Entity } from "../../components/Entity";
import { Card, ErrorBox, Loading } from "../../components/States";
import { ago } from "../../lib/format";
import { leftKo } from "../soar/labels";
import { summarize } from "../soar/summary";

export function SoarCard({ now }: { now: number }) {
  const { data, error, isPending } = useActions();
  const { pending, inForce, bad24 } = summarize(data?.actions ?? [], now);

  return (
    <Card
      title="대응 조치 (SOAR)"
      bodyClass=""
      actions={
        <Link to="/soar" className="text-xs font-medium text-accent hover:underline">
          전체 보기
        </Link>
      }
    >
      {isPending ? (
        <Loading />
      ) : error && !data ? (
        <div className="p-4">
          <ErrorBox error={error} />
        </div>
      ) : (
        <div className="px-4 py-3 text-[13px]">
          {pending.length > 0 ? (
            <Link to="/soar" className="block rounded-ctl bg-warning-bg px-3 py-2.5 text-warning hover:underline">
              승인 대기 <b className="num">{pending.length}</b>건 · 10분 안에 승인하지 않으면 실행되지 않습니다
            </Link>
          ) : (
            <div className="rounded-ctl bg-surface-2 px-3 py-2.5 text-muted">승인을 기다리는 조치가 없습니다</div>
          )}
          {pending.length > 0 && (
            <ul className="mt-2">
              {pending.slice(0, 3).map((a) => (
                <li key={a.id} className="flex items-center gap-2 py-1">
                  {a.event_id != null && <Entity type="event" value={a.event_id} />}
                  <span className="truncate text-fg-2">{a.label}</span>
                  <span className="ml-auto shrink-0 text-xs text-faint">{ago(a.proposed_at, now)}</span>
                </li>
              ))}
            </ul>
          )}

          <div className="mt-3 border-t border-line pt-3 pb-1 text-xs font-semibold text-muted">
            차단 중 <span className="num">{inForce.length}</span>
          </div>
          {inForce.length === 0 ? (
            <p className="py-1 text-xs text-faint">지금 차단 중인 주소가 없습니다</p>
          ) : (
            <ul>
              {inForce.map((a) => (
                <li key={a.id} className="flex items-center gap-2 py-1">
                  <span className="size-2 shrink-0 rounded-full bg-danger" />
                  <span className="font-mono text-[12.5px] text-fg-2">{a.target}</span>
                  <span className="truncate text-xs text-muted">{a.hostname}</span>
                  <span className="ml-auto shrink-0 text-xs text-faint">{a.active_until ? leftKo(a.active_until, now) : ""}</span>
                </li>
              ))}
            </ul>
          )}
          {bad24 > 0 && <p className="mt-2 text-xs text-danger">최근 24시간 실패·거부·만료 {bad24}건</p>}
        </div>
      )}
    </Card>
  );
}
