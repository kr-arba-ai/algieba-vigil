// Light/dark theme: stored in localStorage `vigil-theme`, applied as
// data-theme="dark" on <html> (index.html applies it before first paint).

import { useSyncExternalStore } from "react";

export type Theme = "light" | "dark";
const KEY = "vigil-theme";
const listeners = new Set<() => void>();

function current(): Theme {
  return document.documentElement.dataset.theme === "dark" ? "dark" : "light";
}

export function setTheme(t: Theme) {
  if (t === "dark") document.documentElement.dataset.theme = "dark";
  else delete document.documentElement.dataset.theme;
  try {
    localStorage.setItem(KEY, t);
  } catch {
    /* private mode: theme just isn't remembered */
  }
  listeners.forEach((l) => l());
}

export function useTheme(): Theme {
  return useSyncExternalStore(
    (l) => {
      listeners.add(l);
      return () => listeners.delete(l);
    },
    current,
  );
}

/** Reads a CSS variable, e.g. for chart colors. */
export function cssVar(name: string): string {
  return getComputedStyle(document.documentElement).getPropertyValue(name).trim();
}
