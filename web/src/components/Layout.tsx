import { Outlet } from "@tanstack/react-router";
import type { ReactNode } from "react";
import { AuthGate } from "./AuthGate";
import { RefreshIndicator } from "./RefreshIndicator";
import { Sidebar } from "./Sidebar";

export function Layout() {
  return (
    <AuthGate>
      <div className="flex min-h-full">
        <Sidebar />
        <main className="min-w-0 flex-1">
          <Outlet />
        </main>
      </div>
    </AuthGate>
  );
}

/** Page title row; every screen starts with one. */
export function PageHeader({ title, desc, actions }: { title: ReactNode; desc?: ReactNode; actions?: ReactNode }) {
  return (
    <header className="sticky top-0 z-20 flex items-center justify-between gap-4 border-b border-line bg-bg/90 px-8 py-4 backdrop-blur">
      <div className="min-w-0">
        <h1 className="truncate text-[19px] font-bold text-fg">{title}</h1>
        {desc && <p className="mt-0.5 truncate text-[13px] text-muted">{desc}</p>}
      </div>
      <div className="flex shrink-0 items-center gap-3">
        {actions}
        <RefreshIndicator />
      </div>
    </header>
  );
}

export function Page({ children }: { children: ReactNode }) {
  return <div className="space-y-5 px-8 py-6">{children}</div>;
}
