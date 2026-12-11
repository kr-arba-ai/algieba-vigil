// Rule-tester trace: the condition tree with a ✓/✗ on every node and, for
// each field, what the rule wanted and what the log had.

import type { ConditionTrace, DetectionTrace, ItemTrace } from "../../api/types";
import { matcherKo, reasonKo } from "./labels";

function Mark({ ok }: { ok: boolean }) {
  return <span className={`inline-block w-4 shrink-0 text-center font-bold ${ok ? "text-success" : "text-danger"}`}>{ok ? "✓" : "✗"}</span>;
}

function show(v: unknown): string {
  if (v === undefined || v === null) return "—";
  return typeof v === "string" ? v : JSON.stringify(v);
}

function Item({ it }: { it: ItemTrace }) {
  return (
    <li className="flex gap-2 py-1">
      <Mark ok={it.matched} />
      <div className="min-w-0 text-[12.5px]">
        <span className="font-mono text-fg-2">{it.field ?? "(키워드)"}</span>
        <span className="mx-1.5 text-faint">{matcherKo[it.matcher] ?? it.matcher}</span>
        <span className="font-mono break-all text-accent">{it.pattern ?? ""}</span>
        <div className="text-muted">
          로그 값 <span className="font-mono break-all text-fg-2">{show(it.actual)}</span>
          {!it.matched && <span className="ml-2 text-danger">{reasonKo[it.reason] ?? it.reason}</span>}
        </div>
      </div>
    </li>
  );
}

function Detection({ d }: { d: DetectionTrace }) {
  switch (d.type) {
    case "all_of":
      return (
        <ul className="ml-5">
          {d.items.map((it, i) => (
            <Item key={i} it={it} />
          ))}
        </ul>
      );
    case "keywords":
      return (
        <ul className="ml-5">
          <Item it={d.item} />
        </ul>
      );
    case "any_of":
    case "and":
      return (
        <div className="ml-5 border-l border-line pl-3">
          <div className="text-[11.5px] text-faint">{d.type === "any_of" ? "아래 중 하나" : "아래 모두"}</div>
          {d.branches.map((b, i) => (
            <Detection key={i} d={b} />
          ))}
        </div>
      );
    case "conditional":
      return (
        <div className="ml-5">
          <Condition c={d.condition} />
        </div>
      );
    default:
      return <div className="ml-5 text-[12px] text-muted">{d.type}</div>;
  }
}

const opKo = { and: "그리고 (and)", or: "또는 (or)" } as const;

export function Condition({ c }: { c: ConditionTrace }) {
  switch (c.type) {
    case "selection":
      return (
        <div className="py-1">
          <div className="flex items-center gap-2 text-[13px]">
            <Mark ok={c.matched} />
            <span className="font-mono font-semibold text-fg">{c.name}</span>
          </div>
          <Detection d={c.detection} />
        </div>
      );
    case "and":
    case "or":
      return (
        <div className="py-1">
          <div className="flex items-center gap-2 text-[12px] font-semibold text-muted">
            <Mark ok={c.matched} />
            {opKo[c.type]}
          </div>
          <div className="ml-2 border-l border-line pl-3">
            {c.children.map((ch, i) => (
              <Condition key={i} c={ch} />
            ))}
          </div>
        </div>
      );
    case "not":
      return (
        <div className="py-1">
          <div className="flex items-center gap-2 text-[12px] font-semibold text-muted">
            <Mark ok={c.matched} />
            아님 (not) · 아래가 맞지 않아야 함
          </div>
          <div className="ml-2 border-l border-dashed border-line pl-3">
            <Condition c={c.child} />
          </div>
        </div>
      );
    case "quantified":
      return (
        <div className="py-1">
          <div className="flex items-center gap-2 text-[12px] font-semibold text-muted">
            <Mark ok={c.matched} />
            {c.quantifier === "all" ? "모두" : `${c.need}개 이상`} 맞아야 함 · {c.got}개 맞음
          </div>
          <div className="ml-2 border-l border-line pl-3">
            {c.branches.map((b) => (
              <div key={b.name} className="py-1">
                <div className="flex items-center gap-2 text-[13px]">
                  <Mark ok={b.matched} />
                  <span className="font-mono font-semibold">{b.name}</span>
                </div>
                <Detection d={b.detection} />
              </div>
            ))}
          </div>
        </div>
      );
  }
}
