// What Home sums up of a stretch of time. Three things on this computer know a part of it: the hooks (what they kept from
// agents), the findings, and, where a private build records agents (`../../paid`), the recordings: only they know what was
// read and what was sent.
import { useCallback, useEffect, useSyncExternalStore } from "react";
import { call, on } from "../../lib/bridge";
import { useRead } from "../../lib/read";
import { recorded as readRecorded, type Recorded } from "../recordings";
import type { Finding } from "../findings/store";

export const OUTCOMES = ["blocked", "read", "sent"] as const;
/** How an agent's try at a secret ended: refused, read, or sent to somewhere. */
export type Outcome = (typeof OUTCOMES)[number];
export type Counts = Record<Outcome, number>;

/** What the hooks kept from an agent (`src-tauri/src/findings/refusals.rs`). */
export interface Kept {
  agent: string;
  /** A path, or a credential by name. */
  what: string;
  at: number;
}

export interface Activity {
  kept: Kept[];
  /** Null when no agent is recorded on this computer: then nobody knows what was read or sent. */
  recorded: Recorded[] | null;
}

/** One secret an agent tried to get at on one day. That it tried again and again is one thing to know, not many. */
export interface Try {
  key: string;
  agent: string;
  outcome: Outcome;
  /** The file or credential, by a short name. */
  secret: string;
  /** The project, or the site it was sent to. */
  where: string;
  /** The last time that day. */
  at: number;
  /** How often it was recorded that day, which is the least it can have been: the same thing is told once in 15 minutes, and
   *  a read once for each process. */
  times: number;
  /** The files it is about, as the findings name them. */
  files: string[];
  /** The conversation it was recorded in. */
  recording?: string;
}

export interface Overview {
  audited: boolean;
  /** Oldest first; the last is now. */
  steps: ({ label: string; findings: number; agents: number } & Counts)[];
  totals: Counts;
  /** The same stretch of time right before; null when it is longer ago than is kept, or nobody counted yet. */
  before: Counts | null;
  /** The ones that tried most first. */
  agents: ({ name: string } & Counts)[];
  /** The newest first. */
  tries: Try[];
  /** The findings that are new, the newest first. */
  fresh: Finding[];
}

export const RANGES = { day: "Today", week: "7 days", month: "30 days" } as const;
export type Range = keyof typeof RANGES;
const DAYS: Record<Range, number> = { day: 1, week: 7, month: 30 };
/** The hooks and the recorder both keep as much. */
const KEPT_DAYS = 30;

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

/** Agents work on while nobody clicks, so it is read again now and then as long as it can be seen. */
const EVERY = 30_000;

export function useActivity() {
  const kept = useRead(() => call<Kept[]>("plugin:findings|refused"), []);
  const recorded = useRead(readRecorded, ["recordings"]);
  const [one, two] = [kept.again, recorded.again];
  const again = useCallback(() => {
    one();
    two();
  }, [one, two]);
  useEffect(() => on("findings", again), [again]);
  useEffect(() => {
    const timer = setInterval(() => document.visibilityState === "visible" && again(), EVERY);
    return () => clearInterval(timer);
  }, [again]);
  // One that cannot be read does not hide the other, but reads and sends are then not known.
  const read = (kept.data || kept.error) && (recorded.data !== undefined || recorded.error);
  return {
    data: read ? { kept: kept.data ?? [], recorded: recorded.data ?? null } : undefined,
    error: kept.error ?? recorded.error,
    /** Why reads and sends are not known, when that is a failure. */
    unheard: recorded.error,
  };
}

const midnight = (at: number, days = 0) => {
  const d = new Date(at);
  return new Date(d.getFullYear(), d.getMonth(), d.getDate() + days).getTime();
};

/** A path in the user's own folder starts with "~", whoever wrote it down. */
export const short = (what: string) => what.replace(/^(\/Users|\/home)\/[^/]+(?=\/)/, "~");
const nameOf = (path: string) => (/^[~/]/.test(path) ? (path.split("/").filter(Boolean).at(-1) ?? path) : path);
const listed = (names: string[]) => (names.length > 2 ? `${names.length} secrets` : names.join(" and "));

/** Every try there is, the newest first. */
export function triesOf({ kept, recorded }: Activity): Try[] {
  const all = new Map<string, Try>();
  const add = (key: string, one: Omit<Try, "key" | "times">) => {
    const had = all.get(key);
    const times = (had?.times ?? 0) + 1;
    all.set(key, had && had.at >= one.at ? { ...had, times } : { key, ...one, times });
  };
  // The recorder hears of what the hooks refused too, which must not count twice. It names the agent that was started
  // first, and the hook the one that asked, when one agent runs another.
  const heard = new Set<string>();
  const same = (what: string, at: number) => JSON.stringify([short(what), midnight(at)]);
  for (const r of recorded ?? []) {
    for (const s of r.secrets) {
      if (s.outcome === "blocked") heard.add(same(s.what, s.at));
      const sent = s.outcome === "sent";
      add(JSON.stringify([r.id, s.outcome, s.what, midnight(s.at)]), {
        agent: r.agent,
        outcome: s.outcome,
        secret: sent ? listed([...new Set(s.from.map(nameOf))]) || "a secret" : nameOf(s.what),
        where: sent ? `to ${s.what}` : r.folder && `in ${nameOf(r.folder)}`,
        at: s.at,
        files: (sent ? s.from : [s.what]).map(short),
        recording: r.id,
      });
    }
  }
  for (const k of kept) {
    if (heard.has(same(k.what, k.at))) continue;
    add(JSON.stringify([k.agent, same(k.what, k.at)]), {
      agent: k.agent,
      outcome: "blocked",
      secret: nameOf(k.what),
      where: "",
      at: k.at,
      files: [short(k.what)],
    });
  }
  return [...all.values()].sort((a, b) => b.at - a.at);
}

/** One time that an agent read a file, or sent a secret of it out. */
export interface Moment {
  outcome: "read" | "sent";
  agent: string;
  /** The site it was sent to; empty for a read. */
  to: string;
  at: number;
  recording: string;
}

/** Each time that a file was read or a secret of it sent out, the newest first, by the file as the findings name it. */
export function momentsOf(recorded: Recorded[]): Map<string, Moment[]> {
  const all = new Map<string, Moment[]>();
  for (const r of recorded)
    for (const { outcome, what, from, at } of r.secrets) {
      if (outcome === "blocked") continue;
      const sent = outcome === "sent";
      const one = { outcome, agent: r.agent, to: sent ? what : "", at, recording: r.id };
      for (const file of new Set((sent ? from : [what]).map(short))) {
        const had = all.get(file);
        if (had) had.push(one);
        else all.set(file, [one]);
      }
    }
  for (const moments of all.values()) moments.sort((a, b) => b.at - a.at);
  return all;
}

const count = (tries: Try[]): Counts => {
  const n = { blocked: 0, read: 0, sent: 0 };
  for (const t of tries) n[t.outcome]++;
  return n;
};

/** Where each step of the range begins, and its name: hours of today, else days. */
function stepsOf(range: Range, now: number) {
  if (range === "day") {
    const hours = new Date(now).getHours() + 1;
    return Array.from({ length: hours }, (_, h) => {
      const at = new Date(midnight(now)).setHours(h);
      return { at, label: new Date(at).toLocaleTimeString([], { hour: "numeric", minute: "2-digit" }) };
    });
  }
  const form = range === "week" ? ({ weekday: "short" } as const) : ({ day: "numeric", month: "short" } as const);
  return Array.from({ length: DAYS[range] }, (_, i) => {
    const at = midnight(now, i + 1 - DAYS[range]);
    return { at, label: new Date(at).toLocaleDateString([], form) };
  });
}

export function overviewOf(range: Range, activity: Activity, findings: Finding[], now = Date.now()): Overview {
  const starts = stepsOf(range, now);
  const from = starts[0]!.at;
  const every = triesOf(activity);
  const tries = every.filter((t) => t.at >= from);
  const fresh = findings.filter((f) => f.since !== null && f.since >= from).sort((a, b) => b.since! - a.since!);
  const steps = starts.map(({ at, label }, i) => {
    const end = starts[i + 1]?.at ?? Infinity;
    const within = (t: number) => t >= at && t < end;
    return {
      label,
      ...count(tries.filter((t) => within(t.at))),
      findings: fresh.filter((f) => within(f.since!)).length,
      agents: new Set((activity.recorded ?? []).filter((r) => r.began < end && r.last >= at).map((r) => r.agent)).size,
    };
  });
  const days = DAYS[range];
  const [then, until] = [midnight(now, 1 - 2 * days), new Date(now).setDate(new Date(now).getDate() - days)];
  // Against a time when only a part was counted, everything would look like more.
  const first = Math.min(...activity.kept.map((k) => k.at), ...(activity.recorded ?? []).map((r) => r.began));
  const comparable = 2 * days <= KEPT_DAYS && first < midnight(then, 1);
  const names = [...new Set(tries.map((t) => t.agent))];
  const agents = names.map((name) => ({ name, ...count(tries.filter((t) => t.agent === name)) }));
  return {
    audited: activity.recorded !== null,
    steps,
    totals: count(tries),
    before: comparable ? count(every.filter((t) => t.at >= then && t.at <= until)) : null,
    agents: agents.sort((a, b) => sum(b) - sum(a) || a.name.localeCompare(b.name)),
    tries,
    fresh,
  };
}

export const sum = (c: Counts) => c.blocked + c.read + c.sent;

const SPAN: Record<Range, string> = { day: "yesterday by now", week: "the 7 days before", month: "the 30 days before" };

/** How a count compares with the time before, in words; nothing when there is nothing to compare with. */
export function changeOf(range: Range, now: number, before: number | undefined): string | undefined {
  if (!before) return undefined;
  const change = Math.round((now / before - 1) * 100);
  if (change === 0) return `Same as ${SPAN[range]}`;
  return `${Math.abs(change)}% ${change > 0 ? "more" : "less"} than ${SPAN[range]}`;
}
