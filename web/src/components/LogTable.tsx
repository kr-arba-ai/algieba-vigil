// Log rows with click-to-expand: parsed fields on the left, the raw original
// line on the right. Used by 로그 검색 and the event 로그 tab.

import {
  type ColumnDef,
  flexRender,
  getCoreRowModel,
  getExpandedRowModel,
  useReactTable,
} from "@tanstack/react-table";
import { Link } from "@tanstack/react-router";
import { Fragment, useMemo } from "react";
import type { LogRecord } from "../api/types";
import { datasetKo, dateTime } from "../lib/format";
import { Entity } from "./Entity";
import { Empty } from "./States";

function summary(l: LogRecord): string {
  const lab = l.labels ?? {};
  return (
    lab["suricata.signature"] ??
    l.dns?.question_name ??
    l.url?.full ??
    l.file?.path ??
    (typeof l.process?.command_line === "string" ? l.process.command_line : undefined) ??
    l.event.original?.slice(0, 200) ??
    ""
  );
}

const columns: ColumnDef<LogRecord>[] = [
  {
    id: "time",
    header: "시각",
    cell: ({ row }) => <span className="num whitespace-nowrap text-fg-2">{dateTime(row.original["@timestamp"])}</span>,
  },
  { id: "host", header: "호스트", cell: ({ row }) => <Entity type="host" value={row.original.host.name} /> },
  {
    id: "dataset",
    header: "소스",
    cell: ({ row }) => (
      <span className="whitespace-nowrap text-muted">{datasetKo[row.original.event.dataset] ?? row.original.event.dataset}</span>
    ),
  },
  {
    id: "action",
    header: "동작",
    cell: ({ row }) => {
      const e = row.original.event;
      if (!e.action) return <span className="text-faint">미분류</span>;
      return (
        <span className={`font-mono text-[12px] ${e.outcome === "failure" ? "text-danger" : "text-fg-2"}`}>{e.action}</span>
      );
    },
  },
  {
    id: "user",
    header: "사용자",
    cell: ({ row }) => (row.original.user ? <Entity type="user" value={row.original.user.name} /> : <span className="text-faint">–</span>),
  },
  {
    id: "flow",
    header: "출발지 → 목적지",
    cell: ({ row }) => {
      const s = row.original.source?.ip;
      const d = row.original.destination?.ip;
      if (!s && !d) return <span className="text-faint">–</span>;
      return (
        <span className="inline-flex items-center gap-1 whitespace-nowrap">
          {s ? <Entity type="ip" value={s} /> : <span className="text-faint">?</span>}
          <span className="text-faint">→</span>
          {d ? <Entity type="ip" value={d} /> : <span className="text-faint">?</span>}
          {row.original.destination?.port !== undefined && (
            <span className="font-mono text-[11px] text-faint">:{row.original.destination.port}</span>
          )}
        </span>
      );
    },
  },
  {
    id: "summary",
    header: "내용",
    cell: ({ row }) => (
      <span className="line-clamp-1 font-mono text-[12px] break-all text-muted">{summary(row.original)}</span>
    ),
  },
];

export function LogTable({ logs, emptyText = "조건에 맞는 로그가 없습니다." }: { logs: LogRecord[]; emptyText?: string }) {
  // TanStack Table returns non-memoizable functions by design.
  // eslint-disable-next-line react-hooks/incompatible-library
  const table = useReactTable({
    data: logs,
    columns,
    getRowId: (r) => r.id,
    getRowCanExpand: () => true,
    getCoreRowModel: getCoreRowModel(),
    getExpandedRowModel: getExpandedRowModel(),
  });

  if (logs.length === 0) return <Empty title={emptyText} />;
  return (
    <div className="overflow-x-auto">
      <table className="w-full table-fixed text-[13px]">
        <colgroup>
          <col className="w-[150px]" />
          <col className="w-[110px]" />
          <col className="w-[110px]" />
          <col className="w-[140px]" />
          <col className="w-[100px]" />
          <col className="w-[270px]" />
          <col />
        </colgroup>
        <thead>
          {table.getHeaderGroups().map((hg) => (
            <tr key={hg.id}>
              {hg.headers.map((h) => (
                <th key={h.id} className="th">
                  {flexRender(h.column.columnDef.header, h.getContext())}
                </th>
              ))}
            </tr>
          ))}
        </thead>
        <tbody>
          {table.getRowModel().rows.map((row) => (
            <Fragment key={row.id}>
              <tr
                onClick={row.getToggleExpandedHandler()}
                className={`cursor-pointer ${row.getIsExpanded() ? "bg-accent-soft/60" : "hover:bg-surface-2"}`}
              >
                {row.getVisibleCells().map((c) => (
                  <td key={c.id} className="td truncate">
                    {flexRender(c.column.columnDef.cell, c.getContext())}
                  </td>
                ))}
              </tr>
              {row.getIsExpanded() && (
                <tr>
                  <td colSpan={columns.length} className="border-b border-line bg-surface-2 p-0">
                    <LogDetail log={row.original} />
                  </td>
                </tr>
              )}
            </Fragment>
          ))}
        </tbody>
      </table>
    </div>
  );
}

/** Flattens the record into dotted ECS paths, minus the raw line. */
function fields(log: LogRecord): [string, string][] {
  const out: [string, string][] = [];
  const walk = (v: unknown, path: string) => {
    if (path === "event.original" || path === "id") return;
    if (v === null || v === undefined) return;
    if (Array.isArray(v)) {
      if (v.length) out.push([path, v.map(String).join(", ")]);
    } else if (typeof v === "object") {
      for (const [k, x] of Object.entries(v)) walk(x, path ? `${path}.${k}` : k);
    } else {
      out.push([path, String(v)]);
    }
  };
  walk(log, "");
  return out;
}

function pretty(raw: string): string {
  const t = raw.trim();
  if (t.startsWith("{")) {
    try {
      return JSON.stringify(JSON.parse(t), null, 2);
    } catch {
      /* not JSON after all */
    }
  }
  return raw;
}

function LogDetail({ log }: { log: LogRecord }) {
  const f = useMemo(() => fields(log), [log]);
  return (
    <div className="grid gap-4 p-4 lg:grid-cols-[minmax(0,2fr)_minmax(0,3fr)]">
      <div>
        <div className="mb-2 text-xs font-semibold text-muted">파싱된 필드</div>
        <dl className="grid grid-cols-[minmax(110px,auto)_1fr] gap-x-3 gap-y-1 text-[12.5px]">
          {f.map(([k, v]) => (
            <Fragment key={k}>
              <dt className="font-mono text-faint">{k}</dt>
              <dd className="font-mono break-all text-fg-2">{v}</dd>
            </Fragment>
          ))}
        </dl>
      </div>
      <div className="min-w-0">
        <div className="mb-2 flex items-center justify-between text-xs font-semibold text-muted">
          원본
          <Link to="/aegis/test" search={{ log: log.id }} className="font-medium text-accent hover:underline">
            이 로그로 룰 테스트
          </Link>
        </div>
        <pre className="max-h-96 overflow-auto rounded-ctl border border-line bg-surface p-3 font-mono text-[12px] leading-relaxed whitespace-pre-wrap break-all text-fg-2">
          {log.event.original ? pretty(log.event.original) : "(원본 없음)"}
        </pre>
      </div>
    </div>
  );
}
