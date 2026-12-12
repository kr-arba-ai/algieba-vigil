// SOAR state derived from the action list, shared by the SOAR page, the
// overview card and the event list badges.

import type { ActionView } from "../../api/types";

const DAY_MS = 24 * 3600 * 1000;

/** A block still enforced at `now` (the server flag can lag by one poll). */
export function inForceAt(a: ActionView, now: number): boolean {
  return a.in_force && (!a.active_until || new Date(a.active_until).getTime() > now);
}

export interface SoarSummary {
  pending: ActionView[];
  inForce: ActionView[];
  done24: number;
  bad24: number;
}

export function summarize(actions: ActionView[], now: number): SoarSummary {
  const recent = (a: ActionView) => !!a.finished_at && now - new Date(a.finished_at).getTime() < DAY_MS;
  return {
    pending: actions.filter((a) => a.status === "proposed"),
    inForce: actions.filter((a) => inForceAt(a, now)),
    done24: actions.filter((a) => a.status === "succeeded" && recent(a)).length,
    bad24: actions.filter((a) => (a.status === "failed" || a.status === "rejected" || a.status === "expired") && recent(a)).length,
  };
}

/** Per event: open proposals and the latest block end still in force. */
export interface EventSoar {
  pending: number;
  /** Latest `active_until` among blocks in force. */
  until?: string;
  /** Any action at all (for the "대응 조치 있음" filter). */
  any: boolean;
}

export function byEvent(actions: ActionView[], now: number): Map<number, EventSoar> {
  const m = new Map<number, EventSoar>();
  for (const a of actions) {
    if (a.event_id == null) continue;
    const s = m.get(a.event_id) ?? { pending: 0, any: true };
    if (a.status === "proposed") s.pending++;
    if (inForceAt(a, now) && a.active_until && (!s.until || a.active_until > s.until)) s.until = a.active_until;
    m.set(a.event_id, s);
  }
  return m;
}
