import type { ReactNode } from "react";

export function Tabs<T extends string>({
  value,
  onChange,
  items,
}: {
  value: T;
  onChange: (v: T) => void;
  items: { id: T; label: ReactNode }[];
}) {
  return (
    <div className="flex gap-1 border-b border-line" role="tablist">
      {items.map((it) => (
        <button
          key={it.id}
          role="tab"
          type="button"
          aria-selected={value === it.id}
          onClick={() => onChange(it.id)}
          className={`-mb-px border-b-2 px-3.5 py-2.5 text-[13.5px] font-medium ${
            value === it.id ? "border-gold text-fg" : "border-transparent text-muted hover:text-fg-2"
          }`}
        >
          {it.label}
        </button>
      ))}
    </div>
  );
}
