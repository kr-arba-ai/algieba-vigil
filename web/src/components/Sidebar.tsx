// Left navigation: menu groups, theme toggle, collection status card.

import { Link } from "@tanstack/react-router";
import { useAgents, useLogout, useStats } from "../api/queries";
import { roleKo, useUser } from "../lib/session";
import { fmtNum } from "../lib/format";
import { setTheme, useTheme } from "../lib/theme";
import { Logo } from "./Logo";

interface Item {
  to: string;
  label: string;
  /** Optional module: shows a "선택" badge. */
  optional?: boolean;
}

const groups: { label: string; items: Item[] }[] = [
  { label: "현황", items: [{ to: "/", label: "보안 개요" }] },
  {
    label: "처리",
    items: [
      { to: "/events", label: "이벤트 관리" },
      { to: "/soar", label: "SOAR 승인·실행", optional: true },
    ],
  },
  {
    label: "조사",
    items: [
      { to: "/logs", label: "로그 검색" },
      { to: "/hunting", label: "Scout 헌팅 리포트", optional: true },
      { to: "/vulns", label: "취약점 (CVE)", optional: true },
    ],
  },
  { label: "보고", items: [{ to: "/reports", label: "기간 보고서" }] },
  {
    label: "설정",
    items: [
      { to: "/ai-schedule", label: "AI 감시 스케줄링", optional: true },
      { to: "/aegis", label: "Aegis 룰·플레이북", optional: true },
      { to: "/settings", label: "모듈 설정" },
      { to: "/account", label: "계정 설정" },
    ],
  },
];

export function Sidebar() {
  return (
    <aside className="sticky top-0 flex h-screen w-60 shrink-0 flex-col border-r border-line bg-surface">
      <div className="px-5 pt-5 pb-4">
        <Logo />
      </div>
      <nav className="flex-1 overflow-y-auto px-3 pb-3">
        {groups.map((g) => (
          <div key={g.label} className="mt-3 first:mt-0">
            <div className="px-2 pb-1 text-[11px] font-semibold text-muted">{g.label}</div>
            {g.items.map((it) => (
              <Link
                key={it.to}
                to={it.to}
                activeOptions={{ exact: it.to === "/", includeSearch: false }}
                className="flex h-9 items-center justify-between rounded-ctl px-2.5 text-[13.5px] text-fg-2 hover:bg-surface-2"
                activeProps={{ className: "!bg-accent-soft !text-accent font-semibold" }}
              >
                <span>{it.label}</span>
                {it.optional && (
                  <span className="rounded-full border border-line-strong px-1.5 text-[10px] leading-4 font-medium text-faint">
                    선택
                  </span>
                )}
              </Link>
            ))}
          </div>
        ))}
      </nav>
      <div className="space-y-3 border-t border-line p-3">
        <ThemeToggle />
        <StatusCard />
        <UserCard />
      </div>
    </aside>
  );
}

function ThemeToggle() {
  const theme = useTheme();
  const seg = (t: "light" | "dark", label: string) => (
    <button
      type="button"
      onClick={() => setTheme(t)}
      aria-pressed={theme === t}
      className={`h-7 flex-1 rounded-[6px] text-xs font-medium ${
        theme === t ? "bg-surface text-fg shadow-[0_0_0_1px_var(--border-strong)]" : "text-muted hover:text-fg-2"
      }`}
    >
      {label}
    </button>
  );
  return (
    <div className="flex gap-1 rounded-ctl bg-surface-2 p-1" role="group" aria-label="화면 테마">
      {seg("light", "라이트")}
      {seg("dark", "다크")}
    </div>
  );
}

function StatusCard() {
  const { data } = useStats();
  const { data: agents } = useAgents();
  const total = agents?.length ?? 0;
  const connected = agents?.filter((a) => a.status === "online").length ?? 0;
  const dot = !agents ? "bg-faint" : connected === total ? "bg-success" : connected === 0 ? "bg-danger" : "bg-warning";
  const perMin = data ? Math.round(data.logs_last_5m / 5) : null;

  return (
    <div className="rounded-ctl border border-line bg-surface-2 px-3 py-2.5 text-xs">
      <div className="flex items-center justify-between">
        <span className="text-muted">에이전트</span>
        <span className="flex items-center gap-1.5 font-medium text-fg-2">
          <span className={`size-2 rounded-full ${dot}`} />
          <span className="num">{agents ? `${connected}/${total}` : "–"}</span> 연결
        </span>
      </div>
      <div className="mt-1.5 flex items-center justify-between">
        <span className="text-muted">수집</span>
        <span className="num font-medium text-fg-2">{perMin === null ? "–" : `${fmtNum(perMin)}건/분`}</span>
      </div>
      <div className="mt-1.5 flex items-center justify-between">
        <span className="text-muted">버전</span>
        <span className="font-mono text-[11px] text-faint">{data ? `v${data.version}` : "–"}</span>
      </div>
    </div>
  );
}

function UserCard() {
  const user = useUser();
  const logout = useLogout();
  return (
    <div className="flex items-center gap-2.5 px-1">
      <div className="grid size-8 shrink-0 place-items-center rounded-full bg-accent-soft text-[13px] font-bold text-accent">
        {user.display_name.slice(0, 1).toUpperCase()}
      </div>
      <Link to="/account" className="min-w-0 flex-1 leading-tight hover:text-accent" title="계정 설정">
        <div className="truncate text-[13px] font-semibold text-fg">{user.display_name}</div>
        <div className="truncate text-[11px] text-muted">
          {user.login} · {roleKo[user.role]}
        </div>
      </Link>
      <button
        type="button"
        className="rounded-ctl px-2 py-1 text-xs text-muted hover:bg-surface-2 hover:text-fg-2"
        disabled={logout.isPending}
        onClick={() => logout.mutate(undefined, { onSettled: () => window.location.replace("/login") })}
      >
        로그아웃
      </button>
    </div>
  );
}
