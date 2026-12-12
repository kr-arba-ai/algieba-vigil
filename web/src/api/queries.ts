// Query hooks: one place for cache keys and polling rules.

import { keepPreviousData, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api } from "./client";
import { POLL_MS } from "./queryClient";
import type { CreateUser, EventDetail, EventPatch, LogQuery, PatchUser, RuleTestRequest } from "./types";

export const keys = {
  me: ["me"] as const,
  users: ["users"] as const,
  audit: ["auth", "audit"] as const,
  stats: ["stats"] as const,
  agents: ["agents"] as const,
  events: ["events"] as const,
  event: (id: number) => ["event", id] as const,
  eventLogs: (id: number) => ["event", id, "logs"] as const,
  alertsHourly: (hours: number) => ["alerts", "hourly", hours] as const,
  logs: (q: LogQuery) => ["logs", q] as const,
  rules: ["rules"] as const,
  rule: (id: string) => ["rules", id] as const,
  actions: (event?: number) => ["actions", event ?? "all"] as const,
  playbooks: ["playbooks"] as const,
  vulns: ["vulns"] as const,
  eventVulns: (id: number) => ["vulns", "event", id] as const,
};

export const useStats = () => useQuery({ queryKey: keys.stats, queryFn: api.stats, refetchInterval: POLL_MS });

/** Heartbeats arrive once a minute, so polling faster gains nothing. */
export const useAgents = () => useQuery({ queryKey: keys.agents, queryFn: api.agents, refetchInterval: 15_000 });

export const useEvents = () =>
  useQuery({ queryKey: keys.events, queryFn: () => api.events(), refetchInterval: POLL_MS });

export const useEvent = (id: number) =>
  useQuery({ queryKey: keys.event(id), queryFn: () => api.event(id), refetchInterval: POLL_MS });

export const useEventLogs = (id: number, enabled: boolean) =>
  useQuery({ queryKey: keys.eventLogs(id), queryFn: () => api.eventLogs(id), enabled });

export const useAlertsHourly = (hours = 24) =>
  useQuery({ queryKey: keys.alertsHourly(hours), queryFn: () => api.alertsHourly(hours), refetchInterval: 60_000 });

/** Log search does not poll: results should not move while being read. */
export const useLogs = (q: LogQuery) =>
  useQuery({ queryKey: keys.logs(q), queryFn: () => api.logs(q), placeholderData: keepPreviousData });

function useEventUpdate() {
  const qc = useQueryClient();
  return (detail: EventDetail) => {
    qc.setQueryData(keys.event(detail.id), detail);
    void qc.invalidateQueries({ queryKey: keys.events });
    void qc.invalidateQueries({ queryKey: keys.stats });
  };
}

export function usePatchEvent(id: number) {
  const onSuccess = useEventUpdate();
  return useMutation({ mutationFn: (p: EventPatch) => api.patchEvent(id, p), onSuccess });
}

export function useAddNote(id: number) {
  const onSuccess = useEventUpdate();
  return useMutation({
    mutationFn: (message: string) => api.addNote(id, message),
    onSuccess,
  });
}

export function useAnalyze(id: number) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: () => api.analyze(id),
    onSuccess: () => void qc.invalidateQueries({ queryKey: keys.event(id) }),
  });
}

// ---------- accounts ----------

export const useMe = () => useQuery({ queryKey: keys.me, queryFn: api.me, staleTime: 60_000, refetchInterval: 5 * 60_000 });

export const useUsers = () => useQuery({ queryKey: keys.users, queryFn: api.users, staleTime: 30_000 });

export const useAudit = (enabled: boolean) => useQuery({ queryKey: keys.audit, queryFn: api.audit, enabled });

export function useLogin() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({ login, password }: { login: string; password: string }) => api.login(login, password),
    onSuccess: (me) => qc.setQueryData(keys.me, me),
  });
}

export function useLogout() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: api.logout,
    // Drop every cached screen so the next user sees nothing of this one.
    onSettled: () => qc.clear(),
  });
}

export const useChangePassword = () =>
  useMutation({ mutationFn: ({ current, next }: { current: string; next: string }) => api.changePassword(current, next) });

export function useCreateUser() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (u: CreateUser) => api.createUser(u),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: keys.users });
      void qc.invalidateQueries({ queryKey: keys.audit });
    },
  });
}

export function usePatchUser() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({ id, patch }: { id: number; patch: PatchUser }) => api.patchUser(id, patch),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: keys.users });
      void qc.invalidateQueries({ queryKey: keys.audit });
      void qc.invalidateQueries({ queryKey: keys.me });
    },
  });
}

// ---------- Aegis rules ----------

export const useRules = () => useQuery({ queryKey: keys.rules, queryFn: api.rules, refetchInterval: 30_000 });

export const useRule = (id: string, enabled = true) =>
  useQuery({ queryKey: keys.rule(id), queryFn: () => api.rule(id), refetchInterval: 30_000, enabled: enabled && id !== "" });

/** Switch a rule; both the list and the detail refresh (prefix match on "rules"). */
export function useSetRuleEnabled() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({ id, enabled }: { id: string; enabled: boolean }) => api.setRuleEnabled(id, enabled),
    onSuccess: () => void qc.invalidateQueries({ queryKey: keys.rules }),
  });
}

export function useReloadRules() {
  const qc = useQueryClient();
  return useMutation({ mutationFn: api.reloadRules, onSuccess: () => void qc.invalidateQueries({ queryKey: keys.rules }) });
}

export const useRuleTest = () => useMutation({ mutationFn: (r: RuleTestRequest) => api.testRule(r) });

// ---------- SOAR ----------

/** Polls fast: an approved command finishes within seconds. */
export const useActions = (event?: number) =>
  useQuery({ queryKey: keys.actions(event), queryFn: () => api.actions(event), refetchInterval: POLL_MS });

/** Approve / decline / release. Refreshes every action list and, for an
 * event's action, that event (its history gets a line). */
export function useActionStep() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({ id, step, note }: { id: string; step: "approve" | "decline" | "release"; note?: string }) =>
      step === "approve" ? api.approveAction(id) : step === "decline" ? api.declineAction(id, note ?? "") : api.releaseAction(id),
    onSettled: (a) => {
      void qc.invalidateQueries({ queryKey: ["actions"] });
      if (a?.event_id) void qc.invalidateQueries({ queryKey: keys.event(a.event_id) });
    },
  });
}

export const usePlaybooks = () => useQuery({ queryKey: keys.playbooks, queryFn: api.playbooks, refetchInterval: 60_000 });

export function useReloadPlaybooks() {
  const qc = useQueryClient();
  return useMutation({ mutationFn: api.reloadPlaybooks, onSuccess: (d) => qc.setQueryData(keys.playbooks, d) });
}

export const useVulns = () => useQuery({ queryKey: keys.vulns, queryFn: api.vulns, refetchInterval: 60_000 });

export const useEventVulns = (id: number) =>
  useQuery({ queryKey: keys.eventVulns(id), queryFn: () => api.eventVulns(id), refetchInterval: 60_000 });

/** Starts a lookup of every host; results show on the next refetches. */
export function useRescanVulns() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: api.rescanVulns,
    onSuccess: () => setTimeout(() => void qc.invalidateQueries({ queryKey: ["vulns"] }), 15_000),
  });
}
