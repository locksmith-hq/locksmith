import { useCallback, useEffect, useState } from "react";
import { isLive, remote } from "./live";
import { paid, type HeldRole, type RoleChoice } from "./paid";

/**
 * The roles a paid build adds to owner, admin and member, and who holds one. Such a role adds to member: the API still
 * calls its holder a member. Empty without a build that has them, or when `on` is false (the viewer may not read them).
 */
export function useMemberRoles(on: boolean) {
  const [roles, setRoles] = useState<RoleChoice[]>([]);
  const [held, setHeld] = useState<ReadonlyMap<string, HeldRole>>(new Map());
  useEffect(() => {
    const load = paid.memberRoles?.load;
    if (!on || !load) return;
    let here = true;
    load().then(
      (r) => {
        if (!here) return;
        setRoles(r.roles);
        setHeld(r.held);
      },
      // The list still works without them: every holder is a member, which is what it says.
      () => {},
    );
    return () => {
      here = false;
    };
  }, [on]);
  const set = useCallback((email: string, role: HeldRole | null) => {
    setHeld((was) => {
      const now = new Map(was);
      if (role) now.set(email, role);
      else now.delete(email);
      return now;
    });
  }, []);
  return { roles, held, set };
}

/** What a user is called in a Role column: the role they hold, or the built-in one when it has ended. */
export const roleName = (builtIn: string, held?: HeldRole) =>
  builtIn === "Member" && held && !held.ended ? held.name : builtIn;

/**
 * Gives `email` the role picked in a menu: a built-in one by its name, or an added one. The API lets only a member hold
 * an added role, so an admin becomes a member first; if giving the role then fails, they are left with less, not more.
 * `became` hears each step that worked.
 */
export async function changeRole(
  email: string,
  from: { role: string; held?: HeldRole },
  to: { builtIn: string } | { added: RoleChoice },
  became: (role: string, held: HeldRole | null) => void,
) {
  const live = isLive();
  if ("added" in to) {
    if (from.role !== "Member") {
      if (live) await remote.setRole(email, "Member");
      became("Member", null);
    }
    if (live) await paid.memberRoles?.give(email, to.added.id);
    became("Member", to.added);
    return;
  }
  if (from.role !== to.builtIn) {
    // Making a member an admin or owner takes their added role away in the API.
    if (live) await remote.setRole(email, to.builtIn);
  } else if (from.held && live) await paid.memberRoles?.give(email, null);
  became(to.builtIn, null);
}
