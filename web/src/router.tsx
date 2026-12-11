// Route tree (code-based TanStack Router). Search params are validated here so
// screens and entity links can rely on their types.

import { createRootRoute, createRoute, createRouter, Outlet } from "@tanstack/react-router";
import type { EventStatus } from "./api/types";
import { Layout } from "./components/Layout";
import { type Severity, severities, statuses } from "./lib/format";
import { AccountSettingsPage } from "./pages/AccountSettings";
import { EventDetailPage, type EventTab, eventTabs } from "./pages/EventDetail";
import { EventsPage } from "./pages/Events";
import { LoginPage } from "./pages/Login";
import { LogSearchPage, type TimeRange, timeRanges } from "./pages/LogSearch";
import { NotFound } from "./pages/NotFound";
import { OverviewPage } from "./pages/Overview";
import { placeholders, PlaceholderPage } from "./pages/Placeholder";
import { SettingsPage } from "./pages/Settings";

const str = (v: unknown): string | undefined => (typeof v === "string" && v.trim() !== "" ? v.trim() : undefined);
const oneOf = <T extends string>(v: unknown, list: readonly T[]): T | undefined =>
  list.includes(v as T) ? (v as T) : undefined;

const rootRoute = createRootRoute({ component: Outlet });

export interface LoginSearch {
  /** Where to go after logging in (same-origin path only). */
  redirect?: string;
}
const loginRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/login",
  component: LoginPage,
  validateSearch: (s: Record<string, unknown>): LoginSearch => {
    const r = str(s.redirect);
    return { redirect: r && r.startsWith("/") && !r.startsWith("//") ? r : undefined };
  },
});

/** Everything behind login shares the sidebar layout. */
const appRoute = createRoute({ getParentRoute: () => rootRoute, id: "_app", component: Layout, notFoundComponent: NotFound });

const overviewRoute = createRoute({ getParentRoute: () => appRoute, path: "/", component: OverviewPage });

export interface EventsSearch {
  status?: EventStatus | "open";
  sev?: Severity;
  /** Any host / IP / user value; matches events that involve it. */
  entity?: string;
  /** Owner login, or "none" for unassigned. */
  owner?: string;
}
const eventsRoute = createRoute({
  getParentRoute: () => appRoute,
  path: "/events",
  component: EventsPage,
  validateSearch: (s: Record<string, unknown>): EventsSearch => ({
    status: oneOf(s.status, [...statuses, "open"] as const),
    sev: oneOf(s.sev, severities),
    entity: str(s.entity),
    owner: str(s.owner),
  }),
});

export interface EventDetailSearch {
  tab?: EventTab;
}
const eventDetailRoute = createRoute({
  getParentRoute: () => appRoute,
  path: "/events/$eventId",
  component: EventDetailPage,
  validateSearch: (s: Record<string, unknown>): EventDetailSearch => ({ tab: oneOf(s.tab, eventTabs) }),
});

export interface LogsSearch {
  q?: string;
  range?: TimeRange;
  host?: string;
  dataset?: string;
  action?: string;
  ip?: string;
  user?: string;
}
const logsRoute = createRoute({
  getParentRoute: () => appRoute,
  path: "/logs",
  component: LogSearchPage,
  validateSearch: (s: Record<string, unknown>): LogsSearch => ({
    q: str(s.q),
    range: oneOf(s.range, timeRanges),
    host: str(s.host),
    dataset: str(s.dataset),
    action: str(s.action),
    ip: str(s.ip),
    user: str(s.user),
  }),
});

const settingsRoute = createRoute({ getParentRoute: () => appRoute, path: "/settings", component: SettingsPage });
const accountRoute = createRoute({ getParentRoute: () => appRoute, path: "/account", component: AccountSettingsPage });

const placeholderRoutes = placeholders.map((p) =>
  createRoute({ getParentRoute: () => appRoute, path: p.path, component: () => <PlaceholderPage info={p} /> }),
);

const routeTree = rootRoute.addChildren([
  loginRoute,
  appRoute.addChildren([overviewRoute, eventsRoute, eventDetailRoute, logsRoute, settingsRoute, accountRoute, ...placeholderRoutes]),
]);

export const router = createRouter({
  routeTree,
  defaultPreload: "intent",
  scrollRestoration: true,
  defaultNotFoundComponent: NotFound,
});

declare module "@tanstack/react-router" {
  interface Register {
    router: typeof router;
  }
}
