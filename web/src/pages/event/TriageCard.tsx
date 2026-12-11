// Status / owner / resolution editing. Remounted (via key) whenever the
// event changes on the server, so the form always starts from saved values.

import { useState } from "react";
import { usePatchEvent } from "../../api/queries";
import type { EventDetail, EventStatus, Resolution } from "../../api/types";
import { Card, ErrorBox } from "../../components/States";
import { useAnalyst } from "../../lib/analyst";
import { resolutionKo, statuses, statusKo } from "../../lib/format";

export function TriageCard({ ev }: { ev: EventDetail }) {
  const me = useAnalyst();
  const patch = usePatchEvent(ev.id);
  const [status, setStatus] = useState<EventStatus>(ev.status);
  const [owner, setOwner] = useState(ev.owner ?? "");
  const [resolution, setResolution] = useState<Resolution | "">(ev.resolution ?? "");

  const dirty = status !== ev.status || owner.trim() !== (ev.owner ?? "") || (status === "closed" && resolution !== (ev.resolution ?? ""));
  const needsResolution = status === "closed" && !resolution;

  const save = () =>
    patch.mutate({
      status,
      owner: owner.trim(),
      resolution: status === "closed" && resolution ? resolution : undefined,
      actor: me,
    });

  return (
    <Card title="처리">
      <div className="space-y-4">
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
            <input className="ctl min-w-0 flex-1" value={owner} placeholder="미배정" onChange={(e) => setOwner(e.target.value)} />
            {owner.trim() !== me && (
              <button type="button" className="btn" onClick={() => setOwner(me)}>
                나에게
              </button>
            )}
          </div>
        </label>
        {patch.error && <ErrorBox error={patch.error} />}
        <div className="flex items-center justify-end gap-2">
          {needsResolution && <span className="mr-auto text-xs text-warning">종료하려면 판정을 고르세요</span>}
          <button type="button" className="btn-primary" disabled={!dirty || needsResolution || patch.isPending} onClick={save}>
            {patch.isPending ? "저장 중…" : "저장"}
          </button>
        </div>
      </div>
    </Card>
  );
}
