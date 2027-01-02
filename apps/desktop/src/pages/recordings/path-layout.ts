// The Secret path: what of the recording findings stands in which column, and where. React Flow draws it. No React in here.
import { commandId, programOf, type Trace } from "./traces";
import { here, otherOf, type SubAgent } from "./recordings-model";
import { commandsIn, nameOf } from "./recordings-moments";
import { host, type Step } from "./recordings-steps";

/** One row of the recording findings, as the graph needs it. */
export interface Route {
  /** The row's own. */
  id: string;
  trace: Trace;
  name: string;
  /** Under the name of the secret. */
  place: string;
  /** How bad it is, as a colour. */
  dot?: string;
  severity?: string;
}

export const COLUMNS = ["Agent", "Sub-agent", "Started by", "Program", "Secret", "Then"] as const;
const SUB = 1;
/** Where the secret stands. Only it and what follows it say how it ended. */
export const SECRET = 4;
export type Tone = "sent" | "maybe" | "local" | "stopped" | "web" | "plain";
export type PartKind =
  | "agent"
  | "subagent"
  | "command"
  | "shell"
  | "app"
  | "program"
  | "secret"
  | "site"
  | "computer"
  | "stopped";

export interface PathNode {
  id: string;
  column: number;
  kind: PartKind;
  title: string;
  note: string;
  tone: Tone;
  /** The rows whose way leads through it. None for a connection without a secret. */
  routes: string[];
  x: number;
  y: number;
  dot?: string;
  severity?: string;
}
export interface PathEdge {
  id: string;
  from: string;
  to: string;
  tone: Tone;
  routes: string[];
}

export const WIDTH = 152;
export const HEIGHT = 52;
const ACROSS = WIDTH + 36;
const DOWN = HEIGHT + 14;
/** Under the names of the columns. */
const TOP = 34;

/** A site that something connected to without a secret, and what did. */
export interface Connection {
  /** An app that the agent did not start. */
  by?: string;
  sub?: SubAgent;
  started: string;
  program: string;
  to: string;
}

/** Every site that a command reached and that no secret is known to have gone to. */
export function connectionsOf(steps: Step[], traces: Trace[], agent: string): Connection[] {
  const went = new Set(traces.flatMap((t) => (t.to ? t.uses.map((u) => `${u.command} ${t.to}`) : [])));
  const all = new Map<string, Connection>();
  for (const s of steps) {
    if (s.kind === "agent" || s.kind === "secret") continue;
    for (const c of s.commands)
      for (const d of c.deeds) {
        if (d.kind !== "network" || ["Looked up", "Listened on"].includes(d.verb) || d.maybe || d.secretsOf) continue;
        if (here(d.what) || went.has(`${commandId(c)} ${host(d.what)}`)) continue;
        const said = s.kind === "run" || s.kind === "program" ? commandsIn(s.what) : [`${s.verb} ${nameOf(s.what)}`];
        const by = otherOf(c) ?? (c.linked ? "Another program" : undefined);
        const one = {
          ...(by ? { by } : s.sub && { sub: s.sub }),
          started: said.length > 1 ? `${said[0]} and ${said.length - 1} more` : said[0]!,
          program: by ?? programOf(c, agent),
          to: host(d.what),
        };
        all.set(JSON.stringify(one), one);
      }
  }
  return [...all.values()];
}

/** The worst first: a part that several ways lead through has the colour of the worst. */
const TONES: Tone[] = ["sent", "maybe", "local", "stopped", "web", "plain"];
const worse = (a: Tone, b: Tone) => (TONES.indexOf(a) <= TONES.indexOf(b) ? a : b);
const toneOf = ({ outcome }: Trace): Tone =>
  outcome === "sent" || outcome === "maybe" ? outcome : outcome === "read" ? "local" : "stopped";

const END = {
  read: { kind: "computer", title: "Stayed on this computer", note: "No connection followed" },
  denied: { kind: "stopped", title: "Access denied", note: "By the system" },
  blocked: { kind: "stopped", title: "Blocked", note: "By Locksmith" },
} as const;

type Part = Pick<PathNode, "id" | "kind" | "title" | "note"> & Pick<PathNode, "dot" | "severity">;
const OTHER: Part = { id: "2 other", kind: "app", title: "Not started by the agent", note: "Installed by the agent" };

/** The steps of one way, from the agent on. */
function partsOf({ trace: t, name, place, dot, severity }: Route): (Part | undefined)[] {
  const startup = !!t.startup;
  /** The same command of another sub-agent is another way. */
  const own = t.sub ? ` ${t.sub.id}` : "";
  const started: Part = t.by
    ? OTHER
    : startup
      ? { id: "2 every", kind: "shell", title: "Every command", note: "Loaded by the shell" }
      : t.started
        ? { id: `2 ${t.started}${own}`, kind: "command", title: t.started, note: "Command" }
        : { id: `2 itself${own}`, kind: "agent", title: "No command", note: "The agent's own process" };
  const program: Part | undefined = startup
    ? { id: "3 shell", kind: "shell", title: "Shell profile", note: "Runs at each start" }
    : t.program
      ? { id: `3 ${started.id} ${t.program}`, kind: t.by ? "app" : "program", title: t.program, note: "Program" }
      : undefined;
  const site = t.to && { id: `5 ${t.to}`, kind: "site" as const, title: t.to };
  const end: Part = site
    ? { ...site, note: t.outcome === "sent" ? "Transmitted" : "Potentially transmitted" }
    : { id: `5 ${t.outcome}`, ...END[t.outcome as keyof typeof END] };
  return [
    { id: "0", kind: "agent", title: t.agent || "Agent", note: "Agent" },
    t.sub && { id: `1 ${t.sub.id}`, kind: "subagent", title: t.sub.name, note: "Sub-agent" },
    started,
    program,
    { id: `4 ${t.file} ${name}`, kind: "secret", title: name, note: place, ...(dot && { dot, severity }) },
    end,
  ];
}

/** The parts of the graph, each at its place. */
export function pathOf(
  routes: Route[],
  others: Connection[],
): { nodes: PathNode[]; edges: PathEdge[]; columns: number[] } {
  const nodes = new Map<string, PathNode & { rows: number[] }>();
  const edges = new Map<string, PathEdge>();
  const way = (parts: (Part | undefined)[], tone: Tone, row: number, route?: string) => {
    let before: string | undefined;
    for (const [column, part] of parts.entries()) {
      if (!part) continue;
      const last = column === parts.length - 1;
      // Only the secret and what follows it say how it ended.
      const mine: Tone = column >= SECRET ? tone : "plain";
      const had = nodes.get(part.id);
      if (!had)
        nodes.set(part.id, { ...part, column, tone: mine, routes: route ? [route] : [], rows: [row], x: 0, y: 0 });
      else {
        had.rows.push(row);
        had.tone = worse(had.tone, mine);
        if (route && !had.routes.includes(route)) had.routes.push(route);
      }
      if (before) {
        const id = `${before} > ${part.id}`;
        const line: Tone =
          last || (column === SECRET && tone !== "maybe") ? tone : column === SECRET ? "sent" : "plain";
        const was = edges.get(id);
        if (!was) edges.set(id, { id, from: before, to: part.id, tone: line, routes: route ? [route] : [] });
        else {
          was.tone = worse(was.tone, line);
          if (route && !was.routes.includes(route)) was.routes.push(route);
        }
      }
      before = part.id;
    }
  };
  for (const [row, r] of routes.entries()) way(partsOf(r), toneOf(r.trace), row, r.id);
  for (const [i, c] of others.entries()) {
    const started: Part = c.by
      ? OTHER
      : { id: `2 ${c.started}${c.sub ? ` ${c.sub.id}` : ""}`, kind: "command", title: c.started, note: "Command" };
    way(
      [
        { id: "0", kind: "agent", title: routes[0]?.trace.agent || "Agent", note: "Agent" },
        c.sub && { id: `1 ${c.sub.id}`, kind: "subagent", title: c.sub.name, note: "Sub-agent" },
        started,
        { id: `3 ${started.id} ${c.program}`, kind: c.by ? "app" : "program", title: c.program, note: "Program" },
        undefined,
        { id: `5 ${c.to}`, kind: "site", title: c.to, note: "No secret" },
      ],
      "web",
      routes.length + i,
    );
  }
  const all = [...nodes.values()];
  // The sub-agents have a column only where there is one.
  const columns = [...COLUMNS.keys()].filter((c) => c !== SUB || all.some((n) => n.column === SUB));
  for (const [at, column] of columns.entries()) {
    const mean = (n: { rows: number[] }) => n.rows.reduce((a, b) => a + b, 0) / n.rows.length;
    const of = all.filter((n) => n.column === column).sort((a, b) => mean(a) - mean(b));
    let free = 0;
    for (const n of of) {
      n.x = at * ACROSS;
      n.y = Math.max(free, mean(n) * DOWN);
      free = n.y + DOWN;
    }
    // Pushed down to have room, all of the column goes back to the middle of what it belongs to.
    const over = of.reduce((sum, n) => sum + n.y - mean(n) * DOWN, 0) / (of.length || 1);
    const up = Math.min(over, of[0]?.y ?? 0);
    for (const n of of) n.y = n.y - up + TOP;
  }
  return { nodes: all.map(({ rows: _, ...n }) => n), edges: [...edges.values()], columns };
}
