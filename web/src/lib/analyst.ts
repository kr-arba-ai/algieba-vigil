// The analyst name used as `actor` and for "나에게 배정된 이벤트".
// There is no login yet; the name is kept in localStorage.

import { useSyncExternalStore } from "react";

const KEY = "vigil-analyst";
const DEFAULT = "analyst";
const listeners = new Set<() => void>();

function read(): string {
  try {
    return localStorage.getItem(KEY)?.trim() || DEFAULT;
  } catch {
    return DEFAULT;
  }
}

export function setAnalyst(name: string) {
  try {
    localStorage.setItem(KEY, name.trim());
  } catch {
    /* ignore */
  }
  listeners.forEach((l) => l());
}

export function useAnalyst(): string {
  return useSyncExternalStore((l) => {
    listeners.add(l);
    return () => listeners.delete(l);
  }, read);
}
