// A recording finding: how an agent came to a secret and what became of it. Which command it ran, which program of that
// command read the secret, and where the program connected to then. A finding says that a secret stands in a file; this
// says what an agent did with it. Names and places only, never a value: the recording has none. No React in here.
import {
  EARLIER,
  because,
  calledBy,
  otherOf,
  type Command,
  type Deed,
  type Held,
  type SubAgent,
} from "./recordings-model";
import { commandsIn, headOf, nameOf } from "./recordings-moments";
import type { Secret } from "./recordings-state";
import { host, type Step } from "./recordings-steps";

/** One time it happened. */
interface Use {
  /** In milliseconds. */
  at: number;
  /** The step of the timeline, and the program in it. */
  step: string;
  command: string;
  /** The whole command line, when there is one. */
  code?: string;
  times: number;
}

export interface Trace {
  id: string;
  outcome: Secret;
  /** The file, or the name of a credential. */
  file: string;
  /** What the file calls the secret, when the recorder could tell. */
  name?: string;
  line?: number;
  /** The secret itself, however it was used. */
  key: string;
  agent: string;
  /** What the agent ran. None when it did it itself. */
  started?: string;
  /** What read it, and what connected to the site when that is another program. */
  program: string;
  sender?: string;
  /** Every shell loads it as it starts, whatever it runs. */
  startup?: boolean;
  /** The agent installed this program and did not start it. */
  by?: string;
  /** The sub-agent that ran the command. */
  sub?: SubAgent;
  to?: string;
  /** A temporary file into which the secret was copied. */
  temporary?: "there" | "deleted";
  /** The newest first. None while only the summary of the recording tells of it. */
  uses: Use[];
}

/** Commands are made anew each time a recording grows, so they are known by what does not change. */
export const commandId = (c: Command) => `${c.pid} ${c.t}`;

const OF = { read: "read", refused: "denied", blocked: "blocked" } as const;
const SHELL = /^(\S*\/)?(ba|da|z|fi)?sh$/;
/** What a shell only does around the program that matters. */
const named = (text: string) => {
  const all = commandsIn(text);
  return all.find((x) => !SHELL.test(x)) ?? all[0]!;
};

/** What to call the program that did something. */
export function programOf(c: Command, agent: string): string {
  if (c.agent) return agent || "The agent";
  if (c.ours) return "Locksmith";
  if (c.through) return calledBy(c.through);
  if (c.text === EARLIER) return c.program ?? "Earlier program";
  return named(c.text);
}

/** What the agent ran, as the first step of a path. */
function startedBy(s: Step, c: Command): string | undefined {
  if (c.agent || s.kind === "secret") return undefined;
  const top =
    because(c)
      .filter((x) => !x.agent)
      .at(-1) ?? c;
  if (top.text === EARLIER) return "Earlier command";
  if (s.kind === "run" || s.kind === "program") {
    const all = commandsIn(s.what);
    return all.length > 1 ? `${all[0]} and ${all.length - 1} more` : all[0]!;
  }
  return headOf(s).title;
}

const idOf = (t: Omit<Trace, "id" | "uses" | "key" | "agent">) =>
  JSON.stringify([
    t.outcome,
    t.file,
    t.name,
    t.startup ? "" : t.program,
    t.startup ? "" : t.started,
    t.to,
    t.by,
    t.startup ? "" : t.sub?.id,
  ]);

/** Every recording finding in these steps, the worst and newest first. `agent`: what the agent is called. */
export function tracesOf(steps: Step[], agent: string): Trace[] {
  const all = new Map<string, Trace>();
  const gone = new Set<string>();
  for (const s of steps)
    for (const c of s.commands) for (const d of c.deeds) if (d.verb === "Deleted") gone.add(d.what);
  for (const s of steps) {
    // What the agent itself did with secrets has steps of its own.
    if (s.kind === "agent") continue;
    const did = s.commands.flatMap((c) => c.deeds.map((d) => [d, c] as const));
    const reads = did.filter(([d]) => d.secret === "read");
    /** The files of this step whose secrets went on. Their read is told with that. */
    const left = new Set<string>();
    const add = (c: Command, d: Deed, more: Pick<Trace, "outcome" | "file" | "program"> & Partial<Trace>) => {
      const by = otherOf(c);
      // The line that names the other program is not loaded. It is never told as the agent's.
      if (!by && c.linked) more = { ...more, by: "Another program", program: "Another program" };
      const t = {
        ...more,
        started: by ? undefined : startedBy(s, c),
        ...(by ? { by } : s.sub && !more.startup && { sub: s.sub }),
      };
      const id = idOf(t);
      const had = all.get(id) ?? { ...t, id, key: JSON.stringify([t.file, t.name]), agent, uses: [] };
      all.set(id, had);
      const command = commandId(c);
      const use = had.uses.find((u) => u.step === s.id && u.command === command);
      if (use) {
        use.at = Math.max(use.at, d.t * 1000);
        use.times += d.times;
        return;
      }
      const code = s.kind === "run" || s.kind === "program" ? s.what : undefined;
      had.uses.push({
        at: d.t * 1000,
        step: s.id,
        command,
        ...(code && code !== EARLIER && { code }),
        times: d.times,
      });
    };
    for (const [d, c] of did) {
      const files = d.secretsOf ?? d.maybe;
      if (!files) continue;
      for (const file of files) {
        left.add(file);
        const of = reads.filter(([r]) => r.what === file);
        // The program that connects mostly read it itself. Else it was the last one before that.
        const read = of.find(([, by]) => by === c) ?? of.filter(([r]) => r.t <= d.t).at(-1) ?? of[0];
        const program = programOf(read?.[1] ?? c, agent);
        const sender = programOf(c, agent);
        const held = (d.held ?? []).filter((h) => h.from === file || (!h.from && files.length === 1));
        const each: (Held | undefined)[] = held.length > 0 ? held : [undefined];
        for (const h of each)
          add(c, d, {
            outcome: d.secretsOf ? "sent" : "maybe",
            file,
            program,
            ...(sender !== program && { sender }),
            ...(read?.[0].startup && { startup: true }),
            ...(h && { name: h.name }),
            ...(h?.line && { line: h.line }),
            to: host(d.what),
          });
      }
    }
    for (const [d, c] of did) {
      if (!d.secret || (d.secret === "read" && left.has(d.what))) continue;
      add(c, d, {
        outcome: OF[d.secret],
        file: d.what,
        program: programOf(c, agent),
        ...(d.startup && { startup: true }),
        ...(d.temporary && { temporary: gone.has(d.what) ? ("deleted" as const) : ("there" as const) }),
      });
    }
  }
  const found = [...all.values()];
  for (const t of found) t.uses.sort((a, b) => b.at - a.at);
  return found.sort(worstFirst);
}

const ORDER: Secret[] = ["sent", "maybe", "read", "denied", "blocked"];
export const worstFirst = (a: Trace, b: Trace) =>
  ORDER.indexOf(a.outcome) - ORDER.indexOf(b.outcome) || (b.uses[0]?.at ?? 0) - (a.uses[0]?.at ?? 0);

/** What a recording's summary says of secrets, which is all of it, however little is loaded. */
export interface Summary {
  secret_sent_to: string[];
  secret_maybe?: string[];
  secret_reads: string[];
  secret_tries: string[];
  secret_blocks: string[];
  secret_others?: { by: string; reads: string[]; tries: string[]; blocks: string[] }[];
}

/** One thing of the summary: a file or a credential, or the site that a secret went to. */
export interface Named {
  kind: Secret;
  what: string;
  by?: string;
}

/** What the summary names and no trace tells of: it is further back than what is loaded. */
export function missingIn(r: Summary, traces: Trace[]): Named[] {
  const all: Named[] = [
    ...r.secret_sent_to.map((what) => ({ kind: "sent" as const, what })),
    ...(r.secret_maybe ?? []).map((what) => ({ kind: "maybe" as const, what })),
    ...r.secret_reads.map((what) => ({ kind: "read" as const, what })),
    ...r.secret_tries.map((what) => ({ kind: "denied" as const, what })),
    ...r.secret_blocks.map((what) => ({ kind: "blocked" as const, what })),
    ...(r.secret_others ?? []).flatMap(({ by, reads, tries, blocks }) => [
      ...reads.map((what) => ({ kind: "read" as const, what, by })),
      ...tries.map((what) => ({ kind: "denied" as const, what, by })),
      ...blocks.map((what) => ({ kind: "blocked" as const, what, by })),
    ]),
  ];
  const tells = (t: Trace, n: Named) => {
    if (n.kind === "sent" || n.kind === "maybe") return t.outcome === n.kind && t.to === n.what;
    const same = n.kind === t.outcome || (n.kind === "read" && (t.outcome === "sent" || t.outcome === "maybe"));
    // A server names all files alike, whichever program it was.
    return same && t.file === n.what && (!r.secret_others || (t.by ?? "") === (n.by ?? ""));
  };
  return all.filter((n) => !traces.some((t) => tells(t, n)));
}

/** The same as a trace that only says what happened to which secret. */
export const bare = ({ kind, what, by }: Named, agent: string): Trace => {
  const site = kind === "sent" || kind === "maybe";
  return {
    id: JSON.stringify(["summary", kind, what, by]),
    outcome: kind,
    file: site ? "" : what,
    key: JSON.stringify([site ? `to ${what}` : what, null]),
    agent,
    program: by ?? "",
    ...(by && { by }),
    ...(site && { to: what }),
    uses: [],
  };
};

/** What a secret is called where there is no more to say of it. */
export const secretName = (t: Pick<Trace, "name" | "file">) => t.name ?? (t.file ? nameOf(t.file) : "A secret");
