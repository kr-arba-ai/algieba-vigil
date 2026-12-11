// Connection health for the "마지막 갱신" indicator.
//
// A single failed poll is normal (server restart, slow query), so the UI only
// says "연결 끊김" after FAIL_THRESHOLD failures in a row; any success resets it.

import { useSyncExternalStore } from "react";
import { ApiError } from "./client";

export const FAIL_THRESHOLD = 3;

export interface ConnectionState {
  /** Time of the last successful response, ms since epoch. */
  lastOk: number | null;
  /** Consecutive failed requests. */
  failures: number;
  /** Kind of the latest failure. */
  lastErrorKind: "network" | "http" | null;
}

let state: ConnectionState = { lastOk: null, failures: 0, lastErrorKind: null };
const listeners = new Set<() => void>();

function set(next: ConnectionState) {
  state = next;
  listeners.forEach((l) => l());
}

export function reportSuccess() {
  set({ lastOk: Date.now(), failures: 0, lastErrorKind: null });
}

export function reportFailure(err: unknown) {
  const kind = err instanceof ApiError ? err.kind : "http";
  set({ ...state, failures: state.failures + 1, lastErrorKind: kind });
}

export function useConnection(): ConnectionState {
  return useSyncExternalStore(
    (l) => {
      listeners.add(l);
      return () => listeners.delete(l);
    },
    () => state,
  );
}
