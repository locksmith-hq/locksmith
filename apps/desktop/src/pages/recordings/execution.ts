// The Execution timeline: every command with the programs it started, and a clock on which long pauses are short. No React
// in here.
import { scaleLinear } from "d3-scale";
import { here, type Command } from "./recordings-model";
import { beside, commandsIn, headOf, nameOf } from "./recordings-moments";
import { host, type Step } from "./recordings-steps";
import { commandId, programOf, type Trace } from "./traces";

export type MarkKind = "sent" | "maybe" | "read" | "denied" | "blocked";
export interface Mark {
  kind: MarkKind;
  /** In seconds. */
  t: number;
  label: string;
}

export interface Run {
  id: string;
  /** The command that the findings know it by; none for programs that are told together. */
  command?: string;
  step: Step;
  of?: Command;
  title: string;
  /** In seconds. */
  t: number;
  until: number;
  /** Whether its end is known. */
  ended: boolean;
  failed?: string;
  hosts: string[];
  marks: Mark[];
  runs: Run[];
  /** How many very short programs this line stands for. */
  many?: number;
}

/** A program that ran shorter than this is one of many in a build. */
const SHORT = 1;
/** So many of them after each other are one line. */
const MANY = 4;

const hostsOf = (c: Command) => [
  ...new Set(
    c.deeds
      .filter((d) => d.kind === "network" && !["Looked up", "Listened on"].includes(d.verb) && !here(d.what))
      .map((d) => host(d.what)),
  ),
];

const SAYS: Record<MarkKind, (t: Trace, name: string) => string> = {
  sent: (t, name) => `${name} transmitted to ${t.to}`,
  maybe: (t, name) => `${name} potentially transmitted to ${t.to}`,
  read: (_, name) => `${name} accessed`,
  denied: (_, name) => `Access to ${name} denied`,
  blocked: (_, name) => `Access to ${name} blocked`,
};

/** Programs that were over at once, side by side, are one line that opens. */
function joined(runs: Run[]): Run[] {
  const out: Run[] = [];
  let some: Run[] = [];
  const flush = () => {
    if (some.length < MANY) out.push(...some);
    else {
      const [first] = some;
      out.push({
        id: `${first!.id} and more`,
        step: first!.step,
        title: `${some.length} short programs`,
        t: first!.t,
        until: Math.max(...some.map((r) => r.until)),
        ended: true,
        hosts: [],
        marks: [],
        runs: some,
        many: some.length,
      });
    }
    some = [];
  };
  for (const r of runs) {
    if (r.ended && r.until - r.t < SHORT && !r.runs.length && !r.marks.length && !r.hosts.length && !r.failed)
      some.push(r);
    else {
      flush();
      out.push(r);
    }
  }
  flush();
  return out;
}

/** The commands of these steps, the oldest first, each with what it started. */
export function runsOf(steps: Step[], traces: Trace[], agent: string): Run[] {
  const marks = new Map<string, Mark[]>();
  for (const t of traces) {
    // Each shell reads these. They would stand on every line.
    if (t.startup && t.outcome === "read") continue;
    for (const u of t.uses) {
      const key = `${u.step} ${u.command}`;
      const label = SAYS[t.outcome](t, t.name ?? nameOf(t.file));
      marks.set(key, [...(marks.get(key) ?? []), { kind: t.outcome, t: u.at / 1000, label }]);
    }
  }
  const out: Run[] = [];
  for (const s of steps) {
    if (s.kind === "agent" || s.kind === "asked") continue;
    const mine = new Set(s.commands);
    const under = new Map<Command | undefined, Command[]>();
    for (const c of s.commands) {
      const above = c.parent && mine.has(c.parent) ? c.parent : undefined;
      under.set(above, [...(under.get(above) ?? []), c]);
    }
    const seen = new Set<Command>();
    const of = (c: Command, top: boolean): Run => {
      seen.add(c);
      const runs = (under.get(c) ?? [])
        .filter((x) => !seen.has(x))
        .map((x) => of(x, false))
        .sort((a, b) => a.t - b.t);
      const t = s.kind === "secret" ? s.t : c.t;
      const last = Math.max(t, ...c.deeds.map((d) => d.t), ...runs.map((r) => r.until));
      const said = s.kind === "run" || s.kind === "program" ? commandsIn(c.text) : [];
      return {
        id: `${s.id} ${commandId(c)}`,
        command: commandId(c),
        step: s,
        of: c,
        title: !top
          ? programOf(c, agent)
          : said.length > 1
            ? `${said[0]} and ${said.length - 1} more`
            : (said[0] ?? (s.kind === "read" || s.kind === "file" ? `${s.verb} ${nameOf(s.what)}` : headOf(s).title)),
        t,
        until: s.kind === "secret" ? t : Math.max(c.until ?? last, t),
        ended: s.kind === "secret" || c.until !== undefined,
        ...(c.failed && { failed: c.failed }),
        hosts: hostsOf(c),
        marks: marks.get(`${s.id} ${commandId(c)}`) ?? [],
        runs: joined(runs),
      };
    };
    for (const c of under.get(undefined) ?? []) out.push(of(c, true));
  }
  return out.sort((a, b) => a.t - b.t);
}
/** What ran beside the work: hooks, mostly. */
export const isBeside = (r: Run) => beside(r.step);

/** All marks of a line and of what is folded into it. */
export const marksIn = (r: Run): Mark[] => [...r.marks, ...r.runs.flatMap(marksIn)];
const every = (runs: Run[]): Run[] => runs.flatMap((r) => [r, ...every(r.runs)]);
export const allRuns = every;

export interface Line {
  run: Run;
  depth: number;
  open: boolean;
}
/** The lines that show. A search opens what leads to a hit, and leaves out the rest. */
export function linesOf(runs: Run[], open: ReadonlySet<string>, words = ""): Line[] {
  const w = words.trim().toLowerCase();
  const hit = (r: Run) =>
    [r.title, r.of?.text ?? "", ...r.hosts, ...r.marks.map((m) => m.label)].some((x) => x.toLowerCase().includes(w));
  const any = (r: Run): boolean => hit(r) || r.runs.some(any);
  const go = (all: Run[], depth: number): Line[] =>
    all.flatMap((run) => {
      if (w && !any(run)) return [];
      const is = run.runs.length > 0 && (w ? run.runs.some(any) : open.has(run.id));
      return [{ run, depth, open: is }, ...(is ? go(run.runs, depth + 1) : [])];
    });
  return go(runs, 0);
}

/** The lines above a command, which must be open for it to show. */
export function above(runs: Run[], command: string): string[] | undefined {
  for (const r of runs) {
    if (r.command === command) return [];
    const way = above(r.runs, command);
    if (way) return [r.id, ...way];
  }
  return undefined;
}

/** A pause is this long at least, in seconds, and this part of all that was worked. */
const PAUSE = 15;
const PART = 0.06;
/** A pause takes this part of the whole width. */
const WIDE = 0.035;

export interface Clock {
  /** From a time to its place, 0 to 1, and back. */
  at: (t: number) => number;
  back: (x: number) => number;
  /** The pauses that were made short: where they stand, and how long they were. */
  pauses: { from: number; to: number; took: number }[];
}

/** A clock for these runs, on which nothing long happens where nothing ran. */
export function clockOf(runs: Run[]): Clock {
  const all = every(runs).sort((a, b) => a.t - b.t);
  const spans: [number, number][] = [];
  for (const r of all) {
    const last = spans.at(-1);
    if (last && r.t <= last[1]) last[1] = Math.max(last[1], r.until);
    else spans.push([r.t, r.until]);
  }
  const [from, to] = [spans[0]?.[0] ?? 0, spans.at(-1)?.[1] ?? 1];
  const worked = spans.reduce((n, [a, b]) => n + b - a, 0);
  const long = Math.max(PAUSE, worked * PART);
  const gaps = spans
    .slice(1)
    .map((s, i): [number, number] => [spans[i]![1], s[0]])
    .filter(([a, b]) => b - a > long);
  const open = Math.max(to - from - gaps.reduce((n, [a, b]) => n + b - a, 0), 1);
  const small = open * Math.min(WIDE, 0.4 / (gaps.length || 1));
  const whole = open + small * gaps.length;
  const [times, places] = [[from], [0]];
  let done = from;
  let x = 0;
  for (const [a, b] of gaps) {
    x += (a - done) / whole;
    times.push(a);
    places.push(x);
    x += small / whole;
    times.push(b);
    places.push(x);
    done = b;
  }
  times.push(done + (1 - x) * whole);
  places.push(1);
  const scale = scaleLinear().domain(times).range(places).clamp(true);
  return {
    at: (t) => scale(t),
    back: (at) => scale.invert(at),
    pauses: gaps.map(([a, b]) => ({ from: scale(a), to: scale(b), took: b - a })),
  };
}

/** "0.4s", "1m 12s": how long something ran. */
export function tookOf(s: number): string {
  if (s < 0.05) return "<0.1s";
  if (s < 10) return `${s.toFixed(1)}s`;
  const all = Math.round(s);
  const [h, m] = [Math.floor(all / 3600), Math.floor(all / 60) % 60];
  return [h && `${h}h`, m && `${m}m`, !h && `${all % 60}s`].filter(Boolean).join(" ");
}
