// Typed fetch wrapper for /api/v1. Every failure is an ApiError whose `kind`
// says whether the server was unreachable ("network") or answered with an
// error ("http"), so the UI can tell "연결 끊김" from a server-side problem.

import type {
  ActionList,
  ActionView,
  AgentView,
  AiAnalysis,
  AuditRow,
  CreateUser,
  Me,
  PatchUser,
  User,
  AlertRow,
  EventDetail,
  EventPatch,
  EventView,
  HourCount,
  LogQuery,
  LogRecord,
  PlaybookList,
  RuleDetail,
  RuleList,
  RuleLoadError,
  RuleTestRequest,
  RuleTestResponse,
  Stats,
  EventVulns,
  VulnList,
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
  if (res.status === 204) return undefined as T;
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
  addNote: (id: number, message: string) =>
    request<EventDetail>(`/events/${id}/notes`, { method: "POST", body: JSON.stringify({ message }) }),
  analyze: (id: number) => request<AiAnalysis>(`/events/${id}/ai-analysis`, { method: "POST", body: "{}" }),

  login: (login: string, password: string) =>
    request<Me>("/auth/login", { method: "POST", body: JSON.stringify({ login, password }) }),
  logout: () => request<void>("/auth/logout", { method: "POST", body: "{}" }),
  me: () => request<Me>("/auth/me"),
  changePassword: (current: string, next: string) =>
    request<void>("/auth/password", { method: "POST", body: JSON.stringify({ current, new: next }) }),
  audit: () => request<AuditRow[]>("/auth/audit"),
  users: () => request<User[]>("/users"),
  createUser: (u: CreateUser) => request<User>("/users", { method: "POST", body: JSON.stringify(u) }),
  patchUser: (id: number, p: PatchUser) => request<User>(`/users/${id}`, { method: "PATCH", body: JSON.stringify(p) }),

  rules: () => request<RuleList>("/rules"),
  rule: (id: string) => request<RuleDetail>(`/rules/${encodeURIComponent(id)}`),
  setRuleEnabled: (id: string, enabled: boolean) =>
    request<void>(`/rules/${encodeURIComponent(id)}`, { method: "PATCH", body: JSON.stringify({ enabled }) }),
  reloadRules: () => request<{ rules: number; errors: RuleLoadError[] }>("/rules/reload", { method: "POST", body: "{}" }),
  actions: (event?: number) => request<ActionList>(`/actions${qs({ event, limit: event ? 100 : 300 })}`),
  approveAction: (id: string) => request<ActionView>(`/actions/${id}/approve`, { method: "POST", body: "{}" }),
  declineAction: (id: string, note: string) =>
    request<ActionView>(`/actions/${id}/decline`, { method: "POST", body: JSON.stringify({ note }) }),
  releaseAction: (id: string) => request<ActionView>(`/actions/${id}/release`, { method: "POST", body: "{}" }),
  playbooks: () => request<PlaybookList>("/playbooks"),
  reloadPlaybooks: () => request<PlaybookList>("/playbooks/reload", { method: "POST", body: "{}" }),
  vulns: () => request<VulnList>("/vulns"),
  eventVulns: (id: number) => request<EventVulns>(`/events/${id}/vulns`),
  rescanVulns: () => request<void>("/vulns/rescan", { method: "POST", body: "{}" }),
  testRule: (r: RuleTestRequest) => request<RuleTestResponse>("/rules/test", { method: "POST", body: JSON.stringify(r) }),
};

/** True for "not logged in" (session missing or expired). */
export const isUnauthorized = (e: unknown) => e instanceof ApiError && e.status === 401;
