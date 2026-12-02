import { createContext, ReactNode, useContext } from "react";
import { can, Staff } from "./Shell";

export const staffCtx = createContext<Staff | null>(null);
export const useStaff = () => useContext(staffCtx);

/** Render children only if the signed-in staff member has at least `role`. */
export function Can({ role, children }: { role: string; children: ReactNode }) {
  const s = useStaff();
  return can(s, role) ? <>{children}</> : null;
}
