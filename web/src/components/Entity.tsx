// Clickable host / IP / user / event value. Opens a small menu:
// 이 값으로 로그 검색 · 관련 이벤트 보기 · 복사. Use it wherever such a value
// is shown so every screen pivots the same way.

import { useNavigate } from "@tanstack/react-router";
import { useEffect, useRef, useState } from "react";
import { evtId } from "../lib/format";

export type EntityType = "ip" | "host" | "user" | "event";

interface Props {
  type: EntityType;
  value: string | number;
  className?: string;
}

export function Entity({ type, value, className = "" }: Props) {
  const [pos, setPos] = useState<{ x: number; y: number } | null>(null);
  const btn = useRef<HTMLButtonElement>(null);
  const text = type === "event" ? evtId(Number(value)) : String(value);
  const mono = type === "ip" || type === "event";

  return (
    <>
      <button
        ref={btn}
        type="button"
        onClick={(e) => {
          e.stopPropagation();
          const r = e.currentTarget.getBoundingClientRect();
          setPos(pos ? null : { x: r.left, y: r.bottom + 4 });
        }}
        className={`rounded px-0.5 text-left underline decoration-line-strong decoration-dotted underline-offset-[3px] hover:bg-accent-soft hover:text-accent hover:decoration-accent ${
          mono ? "font-mono text-[12.5px]" : ""
        } ${className}`}
      >
        {text}
      </button>
      {pos && <PivotMenu type={type} value={value} text={text} pos={pos} anchor={btn} onClose={() => setPos(null)} />}
    </>
  );
}

function PivotMenu({
  type,
  value,
  text,
  pos,
  anchor,
  onClose,
}: Props & { text: string; pos: { x: number; y: number }; anchor: React.RefObject<HTMLButtonElement | null>; onClose: () => void }) {
  const navigate = useNavigate();
  const menu = useRef<HTMLDivElement>(null);
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    const down = (e: MouseEvent) => {
      const t = e.target as Node;
      if (!menu.current?.contains(t) && !anchor.current?.contains(t)) onClose();
    };
    const key = (e: KeyboardEvent) => e.key === "Escape" && onClose();
    document.addEventListener("mousedown", down);
    document.addEventListener("keydown", key);
    window.addEventListener("scroll", onClose, true);
    return () => {
      document.removeEventListener("mousedown", down);
      document.removeEventListener("keydown", key);
      window.removeEventListener("scroll", onClose, true);
    };
  }, [anchor, onClose]);

  const go = (fn: () => void) => () => {
    onClose();
    fn();
  };
  const v = String(value);

  const items: { label: string; run: () => void }[] =
    type === "event"
      ? [
          { label: "이벤트 열기", run: go(() => navigate({ to: "/events/$eventId", params: { eventId: text } })) },
          {
            label: "근거 로그 보기",
            run: go(() => navigate({ to: "/events/$eventId", params: { eventId: text }, search: { tab: "logs" } })),
          },
        ]
      : [
          {
            label: "이 값으로 로그 검색",
            run: go(() =>
              navigate({
                to: "/logs",
                search: type === "ip" ? { ip: v } : type === "host" ? { host: v } : { user: v },
              }),
            ),
          },
          { label: "관련 이벤트 보기", run: go(() => navigate({ to: "/events", search: { entity: v } })) },
        ];

  const copy = async () => {
    try {
      await navigator.clipboard.writeText(text);
      setCopied(true);
      setTimeout(onClose, 600);
    } catch {
      onClose();
    }
  };

  // Keep the menu on screen near the right edge.
  const left = Math.min(pos.x, window.innerWidth - 200);
  return (
    <div
      ref={menu}
      role="menu"
      style={{ left, top: pos.y }}
      className="fixed z-50 w-48 overflow-hidden rounded-ctl border border-line-strong bg-surface py-1 text-[13px] shadow-lg shadow-black/10"
      onClick={(e) => e.stopPropagation()}
    >
      <div className="truncate border-b border-line px-3 pt-1 pb-1.5 font-mono text-[11px] text-faint">{text}</div>
      {items.map((it) => (
        <button key={it.label} role="menuitem" type="button" onClick={it.run} className="block w-full px-3 py-1.5 text-left text-fg-2 hover:bg-surface-2">
          {it.label}
        </button>
      ))}
      <button role="menuitem" type="button" onClick={() => void copy()} className="block w-full px-3 py-1.5 text-left text-fg-2 hover:bg-surface-2">
        {copied ? "복사됨" : "복사"}
      </button>
    </div>
  );
}

/** A comma-separated list of entities, or a dash when empty. */
export function EntityList({ type, values, max = 3 }: { type: EntityType; values: string[]; max?: number }) {
  if (values.length === 0) return <span className="text-faint">–</span>;
  const shown = values.slice(0, max);
  return (
    <span className="inline-flex flex-wrap items-center gap-x-1.5 gap-y-0.5">
      {shown.map((v) => (
        <Entity key={v} type={type} value={v} />
      ))}
      {values.length > max && <span className="text-xs text-faint">+{values.length - max}</span>}
    </span>
  );
}
