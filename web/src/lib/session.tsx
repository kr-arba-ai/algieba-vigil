// The logged-in account for screens inside the app layout. AuthGate only
// renders its children once /auth/me answered, so useUser() never waits.

import { createContext, useContext } from "react";
import type { Role, User } from "../api/types";

export const UserContext = createContext<User | null>(null);

export function useUser(): User {
  const u = useContext(UserContext);
  if (!u) throw new Error("useUser() outside AuthGate");
  return u;
}

const rank: Record<Role, number> = { viewer: 0, analyst: 1, admin: 2 };

/** Same rule as the server's `need()`: viewer < analyst < admin. */
export const hasRole = (u: User, role: Role) => rank[u.role] >= rank[role];

export const roleKo: Record<Role, string> = { admin: "관리자", analyst: "분석가", viewer: "조회자" };
