// Query hooks: one place for cache keys and polling rules.

import { keepPreviousData, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api } from "./client";
import { POLL_MS } from "./queryClient";
import type { EventDetail, EventPatch, LogQuery } from "./types";

export const keys = {
  stats: ["stats"] as const,
  agents: ["agents"] as const,
  events: ["events"] as const,
  event: (id: number) => ["event", id] as const,
  eventLogs: (id: number) => ["event", id, "logs"] as const,
  alertsHourly: (hours: number) => ["alerts", "hourly", hours] as const,
  logs: (q: LogQuery) => ["logs", q] as const,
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
    mutationFn: ({ message, actor }: { message: string; actor: string }) => api.addNote(id, message, actor),
    onSuccess,
  });
}

export function useAnalyze(id: number) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (actor: string) => api.analyze(id, actor),
    onSuccess: () => void qc.invalidateQueries({ queryKey: keys.event(id) }),
  });
}
