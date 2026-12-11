// One response action: what, where, why, its state, and the buttons that
// move it on (approve / decline while proposed, release while in force).
// Used on the SOAR screen and in the event detail.

import { Link } from "@tanstack/react-router";
import { useState } from "react";
import { useActionStep, useAgents } from "../../api/queries";
import type { ActionView } from "../../api/types";
import { ErrorBox } from "../../components/States";
import { dateTime, evtId } from "../../lib/format";
import { hasRole, useUser } from "../../lib/session";
import { useNow } from "../../lib/useNow";
import { actionStatusKo, actionStatusTone, leftKo } from "./labels";

export function StatusPill({ a }: { a: ActionView }) {
  const text = a.in_force ? "차단 중" : a.released_at ? "해제됨" : actionStatusKo[a.status];
  const tone = a.in_force ? "border-danger/40 bg-danger-soft text-danger" : actionStatusTone[a.status];
  return <span className={`inline-flex shrink-0 items-center rounded-full border px-2 text-[11.5px] leading-5 font-semibold ${tone}`}>{text}</span>;
}

export function ActionItem({ a, showEvent = true }: { a: ActionView; showEvent?: boolean }) {
  const me = useUser();
  const canAct = hasRole(me, "analyst");
  const step = useActionStep();
  const agents = useAgents();
  const now = useNow();
  const [declining, setDeclining] = useState(false);
  const [note, setNote] = useState("");

  const agent = agents.data?.find((g) => g.agent_id === a.agent_id);
  const responseOff = agent?.agent ? !agent.agent.response : false;
  const busy = step.isPending;

  return (
    <div className="space-y-2.5">
      <div className="flex flex-wrap items-start gap-x-3 gap-y-1">
        <StatusPill a={a} />
        <div className="min-w-0 flex-1">
          <div className="text-[14px] font-semibold text-fg">
            <span className="font-mono">{a.target}</span> {a.label.replace(a.target, "").trim()}
            <span className="ml-1.5 text-[12.5px] font-normal text-muted">@ {a.hostname}</span>
          </div>
          <div className="mt-0.5 text-[12.5px] text-muted">
            {a.playbook_title ? <>플레이북 &ldquo;{a.playbook_title}&rdquo; · </> : null}
            {a.reason}
            {showEvent && a.event_id ? (
              <>
                {" · "}
                <Link to="/events/$eventId" params={{ eventId: evtId(a.event_id) }} className="font-mono text-accent hover:underline">
                  {evtId(a.event_id)}
                </Link>
              </>
            ) : null}
          </div>
        </div>
        <span className="num shrink-0 text-[12px] text-faint" title="제안 시각">
          {dateTime(a.proposed_at)}
        </span>
      </div>

      <Timeline a={a} now={now} />

      {a.status === "proposed" && responseOff && (
        <div className="rounded-ctl border border-warning/30 bg-warning-bg px-3 py-2 text-[12.5px] text-warning">
          {a.hostname}의 에이전트는 대응 기능이 꺼져 있어 승인해도 실행할 수 없습니다. agent.toml의 <code>[response] enabled = true</code>로 켜세요.
        </div>
      )}

      {canAct && a.status === "proposed" && !declining && (
        <div className="flex flex-wrap gap-2">
          <button type="button" className="btn-primary" disabled={busy} onClick={() => step.mutate({ id: a.id, step: "approve" })}>
            승인하고 실행
          </button>
          <button type="button" className="btn" disabled={busy} onClick={() => setDeclining(true)}>
            거절
          </button>
        </div>
      )}
      {canAct && a.status === "proposed" && declining && (
        <div className="flex flex-wrap items-center gap-2">
          <input className="ctl min-w-56 flex-1" placeholder="거절 이유 (선택)" value={note} onChange={(e) => setNote(e.target.value)} />
          <button type="button" className="btn" disabled={busy} onClick={() => step.mutate({ id: a.id, step: "decline", note })}>
            거절하기
          </button>
          <button type="button" className="btn" onClick={() => setDeclining(false)}>
            취소
          </button>
        </div>
      )}
      {canAct && a.in_force && (
        <div>
          <button type="button" className="btn" disabled={busy} onClick={() => step.mutate({ id: a.id, step: "release" })}>
            지금 해제
          </button>
        </div>
      )}
      {step.error && <ErrorBox error={step.error} />}
    </div>
  );
}

/** Who approved, when the agent ran it, what it said. */
function Timeline({ a, now }: { a: ActionView; now: number }) {
  const lines: { t: string | null; text: string; tone?: string }[] = [];
  if (a.decided_at) {
    lines.push({ t: a.decided_at, text: `${a.decided_by ?? "?"} ${a.status === "declined" ? "거절" : "승인"}` });
  }
  if (a.sent_at) lines.push({ t: a.sent_at, text: `${a.hostname} 에이전트가 가져감` });
  if (a.finished_at && a.detail) {
    const bad = a.status === "failed" || a.status === "rejected";
    lines.push({ t: a.finished_at, text: a.detail, tone: bad ? "text-danger" : a.status === "expired" ? "text-muted" : "text-success" });
  }
  if (a.in_force && a.active_until) lines.push({ t: null, text: `${dateTime(a.active_until)}에 자동 해제 (${leftKo(a.active_until, now)})` });
  if (a.released_at) lines.push({ t: a.released_at, text: "차단 해제됨" });
  if (lines.length === 0) return null;
  return (
    <ul className="space-y-1 border-l-2 border-line pl-3 text-[12.5px]">
      {lines.map((l, i) => (
        <li key={i} className={l.tone ?? "text-fg-2"}>
          {l.t && <span className="num mr-2 text-faint">{dateTime(l.t)}</span>}
          {l.text}
        </li>
      ))}
    </ul>
  );
}
