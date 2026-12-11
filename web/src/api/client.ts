// Typed fetch wrapper for /api/v1. Every failure is an ApiError whose `kind`
// says whether the server was unreachable ("network") or answered with an
// error ("http"), so the UI can tell "연결 끊김" from a server-side problem.

import type {
  AgentView,
  AiAnalysis,
  AlertRow,
  EventDetail,
  EventPatch,
  EventView,
  HourCount,
  LogQuery,
  LogRecord,
  Stats,
} from "./types";

export class ApiError extends Error {
  readonly kind: "network" | "http";
  readonly status: number;

  constructor(kind: "network" | "http", message: string, status = 0) {
    super(message);
    this.kind = kind;
    this.status = status;
  }
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  let res: Response;
  try {
    res = await fetch(`/api/v1${path}`, {
      ...init,
      headers: init?.body ? { "Content-Type": "application/json", ...init.headers } : init?.headers,
    });
  } catch (e) {
    throw new ApiError("network", e instanceof Error ? e.message : String(e));
  }
  if (!res.ok) {
    const text = (await res.text().catch(() => "")).trim();
    throw new ApiError("http", text || `HTTP ${res.status}`, res.status);
  }
  return (await res.json()) as T;
}

function qs(params: Record<string, string | number | undefined>): string {
  const p = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) {
    if (v !== undefined && v !== "") p.set(k, String(v));
  }
  const s = p.toString();
  return s ? `?${s}` : "";
}

export const api = {
  stats: () => request<Stats>("/stats"),
  agents: () => request<AgentView[]>("/agents"),
  events: (limit = 500) => request<EventView[]>(`/events${qs({ limit })}`),
  event: (id: number) => request<EventDetail>(`/events/${id}`),
  eventLogs: (id: number) => request<LogRecord[]>(`/events/${id}/logs`),
  alerts: (limit = 100) => request<AlertRow[]>(`/alerts${qs({ limit })}`),
  alertsHourly: (hours = 24) => request<HourCount[]>(`/alerts/hourly${qs({ hours })}`),
  logs: (q: LogQuery) => request<LogRecord[]>(`/logs${qs({ ...q })}`),
  patchEvent: (id: number, patch: EventPatch) =>
    request<EventDetail>(`/events/${id}`, { method: "PATCH", body: JSON.stringify(patch) }),
  addNote: (id: number, message: string, actor: string) =>
    request<EventDetail>(`/events/${id}/notes`, { method: "POST", body: JSON.stringify({ message, actor }) }),
  analyze: (id: number, actor: string) =>
    request<AiAnalysis>(`/events/${id}/ai-analysis`, { method: "POST", body: JSON.stringify({ actor }) }),
};
