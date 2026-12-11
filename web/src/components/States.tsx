import type { ReactNode } from "react";
import { ApiError } from "../api/client";

export function Empty({ title, children }: { title: string; children?: ReactNode }) {
  return (
    <div className="px-6 py-10 text-center">
      <div className="text-sm font-medium text-fg-2">{title}</div>
      {children && <div className="mt-1 text-[13px] text-muted">{children}</div>}
    </div>
  );
}

export function Loading() {
  return <div className="px-6 py-10 text-center text-sm text-faint">불러오는 중…</div>;
}

export function ErrorBox({ error }: { error: unknown }) {
  const msg =
    error instanceof ApiError
      ? error.kind === "network"
        ? "서버에 연결할 수 없습니다."
        : `서버 오류 (${error.status}): ${error.message}`
      : String(error);
  return (
    <div className="rounded-ctl border border-danger/30 bg-danger-soft px-4 py-3 text-[13px] text-danger">{msg}</div>
  );
}

export function Card({
  title,
  actions,
  children,
  className = "",
  bodyClass = "p-5",
}: {
  title?: ReactNode;
  actions?: ReactNode;
  children: ReactNode;
  className?: string;
  bodyClass?: string;
}) {
  return (
    <section className={`card ${className}`}>
      {title && (
        <div className="flex items-center justify-between gap-3 border-b border-line px-5 py-3">
          <h2 className="text-[14px] font-semibold text-fg">{title}</h2>
          {actions}
        </div>
      )}
      <div className={bodyClass}>{children}</div>
    </section>
  );
}
