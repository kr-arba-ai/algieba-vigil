import { useState } from "react";
import { useAddNote } from "../../api/queries";
import type { EventDetail } from "../../api/types";
import { Card, ErrorBox } from "../../components/States";
import { hasRole, useUser } from "../../lib/session";
import { dateTime } from "../../lib/format";

export function NotesCard({ ev }: { ev: EventDetail }) {
  const canEdit = hasRole(useUser(), "analyst");
  const add = useAddNote(ev.id);
  const [text, setText] = useState("");
  const notes = ev.activities.filter((a) => a.kind === "note").reverse();

  const submit = () => {
    const message = text.trim();
    if (!message) return;
    add.mutate(message, { onSuccess: () => setText("") });
  };

  return (
    <Card title={<>메모 <span className="num ml-1 text-faint">{notes.length}</span></>}>
      {canEdit ? (
        <>
      <textarea
        className="ctl h-20 w-full resize-y py-2"
        placeholder="조사 내용, 판단 근거… (Ctrl+Enter로 저장)"
        value={text}
        onChange={(e) => setText(e.target.value)}
        onKeyDown={(e) => {
          if (e.key === "Enter" && (e.ctrlKey || e.metaKey)) submit();
        }}
      />
      {add.error && <div className="mt-2"><ErrorBox error={add.error} /></div>}
      <div className="mt-2 flex justify-end">
        <button type="button" className="btn" disabled={!text.trim() || add.isPending} onClick={submit}>
          {add.isPending ? "저장 중…" : "메모 추가"}
        </button>
      </div>
        </>
      ) : (
        <p className="text-[13px] text-muted">조회자 계정은 메모를 남길 수 없습니다.</p>
      )}
      {notes.length > 0 && (
        <ul className="mt-4 space-y-3 border-t border-line pt-4">
          {notes.map((n, i) => (
            <li key={`${n.at}-${i}`} className="text-[13.5px]">
              <div className="flex items-baseline gap-2 text-xs text-muted">
                <b className="font-semibold text-fg-2">{n.actor}</b>
                <span className="num">{dateTime(n.at)}</span>
              </div>
              <p className="mt-0.5 whitespace-pre-wrap text-fg">{n.message}</p>
            </li>
          ))}
        </ul>
      )}
    </Card>
  );
}
