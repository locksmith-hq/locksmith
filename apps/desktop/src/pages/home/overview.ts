// What Home sums up of a stretch of time.
import { useSyncExternalStore } from "react";
import { call } from "../../lib/bridge";
import { useRead } from "../../lib/read";

export const OUTCOMES = ["blocked", "read", "sent"] as const;
/** How an agent's try at a secret ended: refused, read, or read and sent to somewhere. */
export type Outcome = (typeof OUTCOMES)[number];
export type Counts = Record<Outcome, number>;

export interface Overview {
  /** Whether Agent Audit records this computer: only then are reads and sends known, not just what was blocked. */
  audited: boolean;
  /** Oldest first; the last is now. */
  steps: ({ label: string; findings: number; agents: number } & Counts)[];
  /** How much more or less than the same time before, in percent. */
  change: { blocked: number; sent: number };
  agents: ({ id: string; name: string } & Counts)[];
  latest: { id: number; agent: string; outcome: Outcome; secret: string; where: string; at: number }[];
  /** The findings that are new, by id. */
  fresh: number[];
}

export const RANGES = { day: "Today", week: "7 days", month: "30 days" } as const;
export type Range = keyof typeof RANGES;

let range: Range = "week";
const listeners = new Set<() => void>();
export function setRange(next: Range) {
  range = next;
  listeners.forEach((l) => l());
}
const subscribe = (l: () => void) => {
  listeners.add(l);
  return () => void listeners.delete(l);
};
export const useRange = () => useSyncExternalStore(subscribe, () => range);

export const useOverview = () => useRead(() => call<Overview>("plugin:home|overview"), []);

export const totals = (rows: Counts[]): Counts => ({
  blocked: rows.reduce((n, r) => n + r.blocked, 0),
  read: rows.reduce((n, r) => n + r.read, 0),
  sent: rows.reduce((n, r) => n + r.sent, 0),
});
