// Status / owner / resolution editing. Remounted (via key) whenever the
// event changes on the server, so the form always starts from saved values.
// The server records the logged-in account as the actor.

import { useState } from "react";
import { usePatchEvent, useUsers } from "../../api/queries";
import type { EventDetail, EventStatus, Resolution } from "../../api/types";
import { Card, ErrorBox } from "../../components/States";
import { resolutionKo, statuses, statusKo } from "../../lib/format";
import { hasRole, useUser } from "../../lib/session";

export function TriageCard({ ev }: { ev: EventDetail }) {
  const me = useUser();
  const canEdit = hasRole(me, "analyst");
  const users = useUsers();
  const patch = usePatchEvent(ev.id);
  const [status, setStatus] = useState<EventStatus>(ev.status);
  const [owner, setOwner] = useState(ev.owner ?? "");
  const [resolution, setResolution] = useState<Resolution | "">(ev.resolution ?? "");

  const dirty = status !== ev.status || owner !== (ev.owner ?? "") || (status === "closed" && resolution !== (ev.resolution ?? ""));
  const needsResolution = status === "closed" && !resolution;
  // Assignable: active accounts that may work events, plus the current
  // owner even if that account was since deactivated.
  const assignable = (users.data ?? []).filter((u) => (u.active && hasRole(u, "analyst")) || u.login === ev.owner);
  const ownerKnown = !ev.owner || assignable.some((u) => u.login === ev.owner);

  const save = () =>
    patch.mutate({ status, owner, resolution: status === "closed" && resolution ? resolution : undefined });

  return (
    <Card title="처리">
      <fieldset disabled={!canEdit} className="space-y-4">
        <label className="block">
          <span className="mb-1.5 block text-xs font-medium text-muted">상태</span>
          <select className="ctl w-full" value={status} onChange={(e) => setStatus(e.target.value as EventStatus)}>
            {statuses.map((s) => (
              <option key={s} value={s}>
                {statusKo[s]}
              </option>
            ))}
          </select>
        </label>
        {status === "closed" && (
          <label className="block">
            <span className="mb-1.5 block text-xs font-medium text-muted">
              판정 <span className="text-danger">*</span>
            </span>
            <select className="ctl w-full" value={resolution} onChange={(e) => setResolution(e.target.value as Resolution | "")}>
              <option value="">선택하세요</option>
              {(Object.keys(resolutionKo) as Resolution[]).map((r) => (
                <option key={r} value={r}>
                  {resolutionKo[r]}
                </option>
              ))}
            </select>
          </label>
        )}
        <label className="block">
          <span className="mb-1.5 block text-xs font-medium text-muted">담당자</span>
          <div className="flex gap-2">
            <select className="ctl min-w-0 flex-1" value={owner} onChange={(e) => setOwner(e.target.value)}>
              <option value="">미배정</option>
              {assignable.map((u) => (
                <option key={u.id} value={u.login}>
                  {u.display_name === u.login ? u.login : `${u.display_name} (${u.login})`}
                  {u.active ? "" : " · 비활성"}
                </option>
              ))}
              {!ownerKnown && ev.owner && <option value={ev.owner}>{ev.owner} · 계정 없음</option>}
            </select>
            {canEdit && owner !== me.login && (
              <button type="button" className="btn" onClick={() => setOwner(me.login)}>
                나에게
              </button>
            )}
          </div>
        </label>
        {patch.error && <ErrorBox error={patch.error} />}
        {canEdit ? (
          <div className="flex items-center justify-end gap-2">
            {needsResolution && <span className="mr-auto text-xs text-warning">종료하려면 판정을 고르세요</span>}
            <button type="button" className="btn-primary" disabled={!dirty || needsResolution || patch.isPending} onClick={save}>
              {patch.isPending ? "저장 중…" : "저장"}
            </button>
          </div>
        ) : (
          <p className="text-xs text-muted">조회자 계정은 이벤트를 변경할 수 없습니다.</p>
        )}
      </fieldset>
    </Card>
  );
}
