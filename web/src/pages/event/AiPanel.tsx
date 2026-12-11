// "AI로 분석하기": runs only on click. Shows the verdict and, for trust, the
// exact pseudonymized text that left the server plus the mapping that did not.

import { useAnalyze } from "../../api/queries";
import type { AiAnalysis, EventDetail, Verdict } from "../../api/types";
import { Card, ErrorBox } from "../../components/States";
import { hasRole, useUser } from "../../lib/session";
import { dateTime, fmtNum, verdictKo } from "../../lib/format";

const verdictClass: Record<Verdict, string> = {
  malicious: "bg-danger-bg text-danger",
  suspicious: "bg-warning-bg text-warning",
  benign: "bg-success-bg text-success",
};

export function AiPanel({ ev }: { ev: EventDetail }) {
  const canRun = hasRole(useUser(), "analyst");
  const analyze = useAnalyze(ev.id);
  const past = ev.activities.filter((a) => a.kind === "ai_analysis").reverse();

  return (
    <Card
      title="AI 분석"
      actions={
        canRun && (
          <button type="button" className="btn-primary" disabled={analyze.isPending} onClick={() => analyze.mutate()}>
            {analyze.isPending ? "분석 중…" : analyze.data ? "다시 분석" : "AI로 분석하기"}
          </button>
        )
      }
    >
      {analyze.isPending && (
        <p className="text-[13px] text-muted">
          이벤트·알림·근거 로그를 가명 처리해 보내는 중입니다. 보통 수십 초 걸립니다.
        </p>
      )}
      {analyze.error && <ErrorBox error={analyze.error} />}
      {analyze.data && <Result a={analyze.data} />}
      {!analyze.data && !analyze.isPending && !analyze.error && (
        <p className="text-[13px] text-muted">
          버튼을 누를 때만 실행됩니다. IP·계정·호스트 이름은 <b className="text-fg-2">IP_1, USER_1</b> 같은 가명으로 바꿔 보내고,
          답을 받은 뒤 원래 값으로 되돌립니다.
        </p>
      )}
      {past.length > 0 && (
        <details className="mt-4 border-t border-line pt-3 text-[13px]">
          <summary className="cursor-pointer text-muted hover:text-fg-2">이전 분석 기록 {past.length}건</summary>
          <ul className="mt-2 space-y-2">
            {past.map((p, i) => (
              <li key={`${p.at}-${i}`}>
                <span className="num text-xs text-faint">{dateTime(p.at)}</span> <span className="text-fg-2">{p.message}</span>
              </li>
            ))}
          </ul>
        </details>
      )}
    </Card>
  );
}

function Result({ a }: { a: AiAnalysis }) {
  const r = a.result;
  return (
    <div className="space-y-4 text-[13.5px]">
      <div className="flex items-start gap-3">
        <span
          className={`inline-flex h-6 shrink-0 items-center rounded-md px-2 text-xs font-semibold ${
            r.verdict ? verdictClass[r.verdict] : "bg-surface-2 text-muted"
          }`}
        >
          {r.verdict ? verdictKo[r.verdict] : "판정 없음"}
        </span>
        <p className="leading-relaxed text-fg">{r.summary}</p>
      </div>
      {(r.techniques ?? []).length > 0 && (
        <div>
          <span className="text-xs font-medium text-muted">ATT&amp;CK</span>{" "}
          <span className="font-mono text-[12.5px] text-fg-2">{r.techniques?.join(", ")}</span>
        </div>
      )}
      {(r.next_steps ?? []).length > 0 && (
        <div>
          <div className="mb-1 text-xs font-medium text-muted">다음 조치</div>
          <ol className="list-decimal space-y-1 pl-5 text-fg-2">
            {r.next_steps?.map((s, i) => <li key={i}>{s}</li>)}
          </ol>
        </div>
      )}
      <div className="text-xs text-faint">
        <span className="font-mono">{r.model}</span> · 입력 {fmtNum(r.input_tokens)} / 출력 {fmtNum(r.output_tokens)} 토큰 · 로그{" "}
        {a.log_count}건 · 가명 {a.mappings.length}개
      </div>
      <details className="rounded-ctl border border-line bg-surface-2">
        <summary className="cursor-pointer px-3 py-2 text-[13px] font-medium text-fg-2">AI에 보낸 내용 (가명 처리됨)</summary>
        <div className="space-y-3 border-t border-line p-3">
          <pre className="max-h-80 overflow-auto font-mono text-[12px] leading-relaxed whitespace-pre-wrap break-all text-fg-2">
            {a.sent_context}
          </pre>
          {a.mappings.length > 0 && (
            <div>
              <div className="mb-1 text-xs font-medium text-muted">가명 대응표 · 서버에만 있고 AI에는 보내지 않습니다</div>
              <table className="text-[12.5px]">
                <tbody>
                  {a.mappings.map(([orig, alias]) => (
                    <tr key={alias}>
                      <td className="py-0.5 pr-4 font-mono text-accent">{alias}</td>
                      <td className="py-0.5 font-mono text-fg-2">{orig}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </details>
    </div>
  );
}
