// Shows the app only to a logged-in user; otherwise sends them to /login and
// brings them back to the page they wanted afterwards.

import { useLocation } from "@tanstack/react-router";
import { type ReactNode, useEffect } from "react";
import { isUnauthorized } from "../api/client";
import { useMe } from "../api/queries";
import { UserContext } from "../lib/session";
import { StarMark } from "./Logo";
import { ErrorBox } from "./States";

export function AuthGate({ children }: { children: ReactNode }) {
  const me = useMe();
  const location = useLocation();
  const loggedOut = !me.data && isUnauthorized(me.error);

  // A full page load (not a router navigation) also drops every cached
  // screen of the expired session.
  useEffect(() => {
    if (!loggedOut) return;
    const back = location.href === "/" ? "" : `?redirect=${encodeURIComponent(location.href)}`;
    window.location.replace(`/login${back}`);
  }, [loggedOut, location.href]);

  if (me.data) return <UserContext.Provider value={me.data.user}>{children}</UserContext.Provider>;
  return (
    <div className="grid min-h-full place-items-center p-8">
      {me.error ? (
        <div className="w-full max-w-md">
          <ErrorBox error={me.error} />
        </div>
      ) : (
        <div className="animate-pulse">
          <StarMark size={36} />
        </div>
      )}
    </div>
  );
}
