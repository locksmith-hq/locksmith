/** The admin's pause of every agent: the header's Resume button lifts it. */
export const ADMIN_PAUSE = "admin.agents";

/** What an admin hold can stop, as the console offers it (the core checks these three). */
export const STOPS = [
  { id: "changes", label: "Changes", about: "Every change in the workspace. Reading, export and unlock keep working." },
  { id: "agents", label: "Agents", about: "Every agent is refused, the gateway and the agent MCP endpoint included." },
  { id: "relay", label: "Relayed requests", about: "The gateway relays nothing. Everything else keeps working." },
] as const;

/** Whether owners and admins place and lift this hold from the console: only `admin.*` keys are theirs. */
export const adminHold = (key: string) => key.startsWith("admin.");

/** A hold's key names its owner before the dot: "billing.suspension" is billing's. */
const holdOwner = (key: string) => key.split(".")[0] ?? key;

/**
 * The holds on the workspace that nothing else on screen explains. The admin's agent pause has its Resume button in
 * the header, and a paid build's Banner explains the holds of the owners it names.
 */
export function shownHolds<H extends { key: string }>(items: H[], explained: string[] = []): H[] {
  return items.filter((h) => h.key !== ADMIN_PAUSE && !explained.includes(holdOwner(h.key)));
}

/**
 * The hold that stops agents and that no owner or admin can lift from the console (billing, licence), if any. While
 * there is one, the header offers no Resume: the API would refuse it.
 */
export function agentStopper<H extends { key: string; stops: readonly string[] }>(items: H[]): H | undefined {
  return items.find((h) => h.stops.includes("agents") && !adminHold(h.key));
}
