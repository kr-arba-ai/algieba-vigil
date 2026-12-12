// 이벤트 관리: the work queue. Filters live in the URL so entity links
// ("관련 이벤트 보기") and the overview cards can open a filtered list.

import { Link, useNavigate, useSearch } from "@tanstack/react-router";
import {
  type ColumnDef,
  flexRender,
  getCoreRowModel,
  getSortedRowModel,
  type SortingState,
  useReactTable,
} from "@tanstack/react-table";
import { useMemo, useState } from "react";
import { useActions, useEvents, useUsers } from "../api/queries";
import type { EventView } from "../api/types";
import { RiskChip, StatusBadge } from "../components/Chips";
import { Entity, EntityList } from "../components/Entity";
import { Page, PageHeader } from "../components/Layout";
import { Card, Empty, ErrorBox, Loading } from "../components/States";
import { ago, dateTime, evtId, severities, severityKo, severityOf, statuses, statusKo } from "../lib/format";
import { useUser } from "../lib/session";
import { useNow } from "../lib/useNow";
import type { EventsSearch } from "../router";
import { byEvent, type EventSoar } from "./soar/summary";

function matches(e: EventView, s: EventsSearch, text: string, soar: Map<number, EventSoar>): boolean {
  if (s.soar && !soar.has(e.id)) return false;
  if (s.status === "open" ? e.status === "closed" : s.status && e.status !== s.status) return false;
  if (s.sev && severityOf(e.risk_score) !== s.sev) return false;
  if (s.owner === "none" ? e.owner : s.owner && e.owner !== s.owner) return false;
  if (s.entity) {
    const all = [...e.source_ips, ...e.destination_ips, ...e.user_names, ...e.hosts];
    if (!all.includes(s.entity)) return false;
  }
  if (text) {
    const t = text.toLowerCase();
    if (!e.title.toLowerCase().includes(t) && !evtId(e.id).toLowerCase().includes(t)) return false;
  }
  return true;
}

export function EventsPage() {
  const search = useSearch({ from: "/_app/events" });
  const navigate = useNavigate({ from: "/events" });
  const { data, error, isPending } = useEvents();
  const [text, setText] = useState("");
  const now = useNow();
  const actions = useActions();
  const me = useUser().login;
  const users = useUsers();
  const soar = useMemo(() => byEvent(actions.data?.actions ?? [], now), [actions.data, now]);
  const [sorting, setSorting] = useState<SortingState>([]);

  const rows = useMemo(() => (data ?? []).filter((e) => matches(e, search, text.trim(), soar)), [data, search, text, soar]);
  const set = (patch: Partial<EventsSearch>) => void navigate({ search: (s) => ({ ...s, ...patch }) });
  // Owner choices: accounts, plus owners on events whose account is gone.
  const owners = useMemo(() => {
    const m = new Map<string, string>((users.data ?? []).map((u) => [u.login, u.display_name || u.login]));
    for (const e of data ?? []) if (e.owner && !m.has(e.owner)) m.set(e.owner, e.owner);
    if (search.owner && search.owner !== "none" && !m.has(search.owner)) m.set(search.owner, search.owner);
    return [...m].filter(([login]) => login !== me).sort((a, b) => a[1].localeCompare(b[1], "ko"));
  }, [users.data, data, me, search.owner]);

  const columns = useMemo<ColumnDef<EventView>[]>(
    () => [
      {
        id: "id",
        header: "ID",
        accessorKey: "id",
        cell: ({ row }) => <Entity type="event" value={row.original.id} />,
      },
      {
        id: "title",
        header: "제목",
        accessorKey: "title",
        cell: ({ row }) => (
          <Link
            to="/events/$eventId"
            params={{ eventId: String(row.original.id) }}
            className="font-medium text-fg hover:text-accent"
          >
            {row.original.title}
          </Link>
        ),
      },
      { id: "risk", header: "위험도", accessorKey: "risk_score", cell: ({ row }) => <RiskChip score={row.original.risk_score} /> },
      {
        id: "status",
        header: "상태",
        accessorKey: "status",
        cell: ({ row }) => <StatusBadge status={row.original.status} resolution={row.original.resolution} />,
      },
      {
        id: "owner",
        header: "담당자",
        accessorFn: (e) => e.owner ?? "",
        cell: ({ row }) => row.original.owner ?? <span className="text-faint">미배정</span>,
      },
      {
        id: "flow",
        header: "출발지 → 목적지",
        enableSorting: false,
        cell: ({ row }) => (
          <span className="inline-flex flex-wrap items-center gap-1">
            <EntityList type="ip" values={row.original.source_ips} max={2} />
            <span className="text-faint">→</span>
            <EntityList type="ip" values={row.original.destination_ips} max={2} />
          </span>
        ),
      },
      {
        id: "users",
        header: "사용자",
        enableSorting: false,
        cell: ({ row }) => <EntityList type="user" values={row.original.user_names} max={2} />,
      },
      {
        id: "alerts",
        header: "알림",
        accessorKey: "alert_count",
        cell: ({ row }) => <span className="num">{row.original.alert_count}</span>,
      },
      {
        id: "last",
        header: "마지막 활동",
        accessorKey: "last_seen",
        cell: ({ row }) => (
          <span className="whitespace-nowrap text-muted" title={dateTime(row.original.last_seen)}>
            {ago(row.original.last_seen, now)}
          </span>
        ),
      },
    ],
    [now],
  );

  // TanStack Table returns non-memoizable functions by design.
  // eslint-disable-next-line react-hooks/incompatible-library
  const table = useReactTable({
    data: rows,
    columns,
    state: { sorting },
    onSortingChange: setSorting,
    getRowId: (r) => String(r.id),
    getCoreRowModel: getCoreRowModel(),
    getSortedRowModel: getSortedRowModel(),
  });

  const statusTabs: { v: EventsSearch["status"]; label: string }[] = [
    { v: "open", label: "열림" },
    { v: undefined, label: "전체" },
    ...statuses.map((s) => ({ v: s, label: statusKo[s] })),
  ];

  return (
    <>
      <PageHeader title="이벤트 관리" desc="알림을 묶은 처리 단위. 위험도·상태로 걸러 보고 담당·종료를 처리합니다." />
      <Page>
        <div className="flex flex-wrap items-center gap-3">
          <div className="flex rounded-ctl border border-line-strong bg-surface p-0.5">
            {statusTabs.map((t) => (
              <button
                key={t.label}
                type="button"
                onClick={() => set({ status: t.v })}
                className={`h-8 rounded-[6px] px-3 text-[13px] ${
                  search.status === t.v ? "bg-accent-soft font-semibold text-accent" : "text-muted hover:text-fg-2"
                }`}
              >
                {t.label}
              </button>
            ))}
          </div>
          <select
            className="ctl"
            value={search.sev ?? ""}
            onChange={(e) => set({ sev: (e.target.value || undefined) as EventsSearch["sev"] })}
            aria-label="위험도"
          >
            <option value="">위험도 전체</option>
            {severities.map((s) => (
              <option key={s} value={s}>
                {severityKo[s]}
              </option>
            ))}
          </select>
          <select className="ctl" value={search.owner ?? ""} onChange={(e) => set({ owner: e.target.value || undefined })} aria-label="담당자">
            <option value="">담당자 전체</option>
            <option value="none">담당자 없음</option>
            <option value={me}>내 담당 ({me})</option>
            {owners.map(([login, name]) => (
              <option key={login} value={login}>
                {name === login ? login : `${name} (${login})`}
              </option>
            ))}
          </select>
          <input className="ctl w-60" placeholder="제목 또는 EVT 번호" value={text} onChange={(e) => setText(e.target.value)} />
          <button
            type="button"
            onClick={() => set({ soar: search.soar ? undefined : true })}
            className={`ctl ${search.soar ? "border-accent/40 bg-accent-soft font-semibold text-accent" : "text-muted"}`}
            aria-pressed={!!search.soar}
          >
            대응 조치 있음
          </button>
          {search.entity && <FilterChip label={`관련: ${search.entity}`} onClear={() => set({ entity: undefined })} />}
          <span className="ml-auto text-[13px] text-muted">
            <b className="num text-fg-2">{rows.length}</b>건
          </span>
        </div>

        <Card bodyClass="">
          {isPending ? (
            <Loading />
          ) : error && !data ? (
            <div className="p-4">
              <ErrorBox error={error} />
            </div>
          ) : rows.length === 0 ? (
            <Empty title="조건에 맞는 이벤트가 없습니다">필터를 바꾸거나 해제해 보세요.</Empty>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-[13px]">
                <thead>
                  {table.getHeaderGroups().map((hg) => (
                    <tr key={hg.id}>
                      {hg.headers.map((h) => {
                        const sorted = h.column.getIsSorted();
                        return (
                          <th key={h.id} className="th">
                            {h.column.getCanSort() ? (
                              <button type="button" onClick={h.column.getToggleSortingHandler()} className="inline-flex items-center gap-1 hover:text-fg-2">
                                {flexRender(h.column.columnDef.header, h.getContext())}
                                <span className="text-faint">{sorted === "asc" ? "▲" : sorted === "desc" ? "▼" : ""}</span>
                              </button>
                            ) : (
                              flexRender(h.column.columnDef.header, h.getContext())
                            )}
                          </th>
                        );
                      })}
                    </tr>
                  ))}
                </thead>
                <tbody>
                  {table.getRowModel().rows.map((row) => (
                    <tr key={row.id} className={`hover:bg-surface-2 ${row.original.status === "closed" ? "opacity-70" : ""}`}>
                      {row.getVisibleCells().map((c) => (
                        <td key={c.id} className="td">
                          {flexRender(c.column.columnDef.cell, c.getContext())}
                        </td>
                      ))}
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Card>
      </Page>
    </>
  );
}

export function FilterChip({ label, onClear }: { label: string; onClear: () => void }) {
  return (
    <span className="inline-flex h-8 items-center gap-1.5 rounded-full border border-accent/40 bg-accent-soft pr-1 pl-3 text-[13px] text-accent">
      {label}
      <button type="button" onClick={onClear} className="grid size-6 place-items-center rounded-full hover:bg-accent/15" aria-label="필터 해제">
        ×
      </button>
    </span>
  );
}
