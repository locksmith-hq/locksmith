// A recording as a timeline (recordings.tsx): the story of recordings-model.ts told in steps, one for each thing the
// agent set out to do. No React and nothing of the console in here, so the desktop app draws the same steps.
import {
  GIT,
  because,
  dull,
  here,
  outcomes,
  storyOf,
  withOlder,
  type Command,
  type Deed,
  type Lines,
  type Loaded,
  type Outcome,
  type Story,
  type SubAgent,
} from "./recordings-model";

type StepKind = "asked" | "agent" | "run" | "file" | "read" | "network" | "tool" | "program" | "secret";

/** What a step led to, one line for each kind of thing. */
export interface Effect {
  kind: "secret" | "file" | "network" | "process" | "read";
  /** "Deleted", "Reached". */
  verb: string;
  /** Files with their whole path, or sites. */
  names: string[];
}

export interface Step {
  id: string;
  /** In seconds, as `until`, which is there once the end is known. */
  t: number;
  until?: number;
  kind: StepKind;
  /** "Ran", "Edited", "Read". */
  verb: string;
  /** The command, the file or the site it is about. */
  what: string;
  /** How it failed. */
  failed?: string;
  /** The sub-agent that did it. None when the agent itself did, or when nobody says. */
  sub?: SubAgent;
  /** Its hooks say what the agent asked for, and it did not ask for this. */
  unasked?: boolean;
  /** It ran while a tool call did, which does not say that it asked for this. */
  meanwhile?: boolean;
  /** How often in a row it did just this, and when it last began to. */
  times?: number;
  latest?: number;
  effects: Effect[];
  /** The command itself, then those it started. */
  commands: Command[];
}

/** A site by its name, without the address and the usual port. One elsewhere cannot pass for this computer. */
export const host = (what: string) => {
  const [name, address] = what.split(" (") as [string, string | undefined];
  return (address && here(name) && !here(what) ? address.replace(/\)$/, "") : name).replace(/:443$/, "");
};
/** Git keeps its own files, which say nothing one by one. */
const file = (d: Deed) => (d.verb === "Changed" ? d.what.replace(/ \([^()]*\)$/, "") : d.what).replace(GIT, "$1");

const ORDER: Effect["kind"][] = ["secret", "file", "network", "process", "read"];
/** A secret that left the computer is said before one that was only read, and what was blocked after both. */
const rank = (e: Effect) =>
  e.verb.startsWith("Sent a secret")
    ? -1
    : e.verb.startsWith("May have sent")
      ? -0.5
      : ORDER.indexOf(e.kind) + (e.verb === SECRETS.blocked ? 0.5 : e.verb === BRIEF ? 0.7 : 0);
const SECRETS = { read: "Read secrets from", refused: "Tried to read secrets from", blocked: "Blocked from reading" };

/** What the user's own profile loads into every shell. It is among the secrets of the recording, not in each title. */
export const STARTUP = "Its shell started with secrets from";

/** Files that were there only while the step ran. */
export const BRIEF = "Made and deleted";

/** What came of the files, in few words: each file once, and all that Git wrote for itself as one. */
function filesOf(deeds: Deed[]): [verb: string, name: string][] {
  const all = outcomes(deeds);
  const git = new Map<string, Set<string>>();
  for (const o of all) {
    const dir = GIT.test(o.path) && !o.path.includes(" to ") ? o.path.replace(GIT, "$1") : undefined;
    if (dir) git.set(dir, (git.get(dir) ?? new Set()).add(o.verb));
  }
  const kept = all.filter((o) => !GIT.test(o.path));
  // A new folder is told by the new files in it.
  const full = (o: Outcome) =>
    o.verb === "Created folder" &&
    kept.some(
      (x) => x !== o && x.brief === o.brief && /^[\\/]/.test(x.path.slice(o.path.length)) && x.path.startsWith(o.path),
    );
  return [
    ...kept.filter((o) => !full(o)).map((o): [string, string] => [o.brief ? BRIEF : o.verb, o.path]),
    ...[...git].map(([dir, verbs]): [string, string] => [verbs.size === 1 ? [...verbs][0]! : "Changed", dir]),
  ];
}

/** Reading Git's files, its settings or a program to run it says nothing about the work. The details still have it. */
const QUIET = /[\\/](\.git([\\/].*)?|\.?gitconfig|bin[\\/][^\\/]+)$/;

/** What these deeds come to. `except` is what the step's title says already. */
export function effectsOf(deeds: Deed[], except = ""): Effect[] {
  const all = new Map<string, Effect>();
  const add = (kind: Effect["kind"], verb: string, name: string) => {
    if (kind !== "secret" && name === except) return;
    const had = all.get(`${kind} ${verb}`);
    if (!had) all.set(`${kind} ${verb}`, { kind, verb, names: [name] });
    else if (!had.names.includes(name)) had.names.push(name);
  };
  const reached = new Set(deeds.filter((d) => d.kind === "network" && d.verb !== "Looked up").map((d) => host(d.what)));
  for (const [verb, name] of filesOf(deeds)) add("file", verb, name);
  for (const d of deeds) {
    if (d.secretsOf) add("secret", `Sent a secret from ${d.secretsOf.join(" and ")} to`, host(d.what));
    if (d.maybe) {
      add("secret", `May have sent a secret from ${d.maybe.join(" and ")} to`, host(d.what));
      continue;
    }
    if (d.startup) add("read", STARTUP, file(d));
    else if (d.secret) add("secret", SECRETS[d.secret], file(d));
    else if (d.kind === "file") continue;
    else if (d.kind === "read") {
      if (!QUIET.test(d.what)) add(d.kind, d.verb, d.what);
    } else if (d.kind === "process") add(d.kind, d.verb, d.what);
    else if (d.verb === "Listened on") add("network", d.verb, d.what);
    // The address of one on this computer stays: its name alone looks like a site.
    else if (d.verb !== "Looked up") add("network", "Reached", here(d.what) ? d.what : host(d.what));
    else if (!reached.has(d.what)) add("network", d.verb, d.what);
  }
  return [...all.values()].sort((a, b) => rank(a) - rank(b));
}

/** What a tool that ran no command did, from its name: agents name them alike. */
function used(c: Command): Pick<Step, "kind" | "verb" | "what"> {
  const tool = c.tool ?? "";
  if (c.starts !== undefined)
    return { kind: "tool", verb: "Started", what: c.starts ? `sub-agent ${c.starts}` : "a sub-agent" };
  const [, server, name] = /^mcp__(.+?)__(.+)$/.exec(tool) ?? [];
  // A server that came with a plugin is called "plugin_<plugin>_<server>".
  if (server) return { kind: "tool", verb: "Used", what: `${name} of ${server.replace(/^plugin_.*_(?=[^_]+$)/, "")}` };
  if (tool === "ToolSearch") return { kind: "tool", verb: "Used", what: tool };
  const changed = c.deeds.filter((d) => d.kind === "file");
  const path = /^(\/|[a-z]:[\\/]|~|\.{0,2}[\w-]*[\\/])[^\n]*$|^[\w-]+\.\w+$/i.test(c.text) ? c.text : "";
  if (/todo|task|plan/i.test(tool)) return { kind: "tool", verb: "Used", what: tool };
  if (/web|fetch|browse|url/i.test(tool)) return { kind: "network", verb: "Opened", what: c.text || tool };
  if (/edit|write|patch|create|replace/i.test(tool) || changed.length > 0) {
    const what = path || (changed[0] ? file(changed[0]) : "");
    const made = changed.find((d) => file(d) === what)?.verb;
    const verb = made === "Created" ? made : /write|create/i.test(tool) ? "Wrote" : "Edited";
    if (what) return { kind: "file", verb: c.failed ? "Tried to edit" : verb, what };
  }
  if (/grep|glob|search|find|list|ls/i.test(tool)) return { kind: "read", verb: "Searched for", what: c.text || tool };
  if (/read|view|open|cat/i.test(tool) && c.text)
    return { kind: "read", verb: c.failed ? "Tried to read" : "Read", what: c.text };
  return { kind: "tool", verb: "Used", what: c.text ? `${tool}: ${c.text}` : tool };
}

/** The name of the sub-agent that this step started. None when it started none, and empty when that one has no name. */
export const startsOf = (s: Step) => (s.kind === "tool" ? s.commands[0]?.starts : undefined);

const timelines = new WeakMap<Story, Step[]>();

/** The timeline of a recording, from its start. It is made once for a story. */
export function stepsOf(s: Story): Step[] {
  const steps = timelines.get(s) ?? newStepsOf(s);
  timelines.set(s, steps);
  return steps;
}

function newStepsOf(s: Story): Step[] {
  const steps: Step[] = [];
  const under = new Map<Command, Step>();
  const own: Command[] = [];
  const ids = new Set<string>();
  const add = (c: Command, more: Partial<Step> & Pick<Step, "kind" | "verb" | "what">) => {
    // The same whatever else is loaded, so that an opened step stays open when older ones come.
    let id = `${c.pid} ${c.t} ${more.what}`;
    while (ids.has(id)) id += "'";
    ids.add(id);
    const step: Step = {
      id,
      t: c.t,
      ...(c.until !== undefined && { until: c.until }),
      ...(c.failed && { failed: c.failed }),
      ...(c.sub && { sub: c.sub }),
      effects: [],
      commands: [c],
      ...more,
    };
    steps.push(step);
    return step;
  };
  for (const c of s.commands) {
    if (c.agent) {
      own.push(c);
      // What the agent sends of its own accord, to its model mostly, stands at its own moment.
      const sent = new Map<string, Deed[]>();
      for (const d of c.deeds) if (d.secretsOf) sent.set(host(d.what), [...(sent.get(host(d.what)) ?? []), d]);
      for (const [to, deeds] of sent) {
        const from = [...new Set(deeds.flatMap((d) => d.secretsOf!))].join(" and ");
        const only: Command = { ...c, deeds, routine: 0 };
        const step = add(only, {
          kind: "secret",
          verb: `${s.agent} itself sent`,
          what: `a secret from ${from} to ${to}`,
        });
        step.t = deeds[0]!.t;
        delete step.until;
      }
      // So do the secrets it reads in its own process, when it called no tool for that.
      for (const [secret, did] of [
        ["read", "itself read"],
        ["refused", "itself tried to read"],
        ["blocked", "was blocked from reading"],
      ] as const) {
        const deeds = c.deeds.filter((d) => d.secret === secret);
        if (deeds.length === 0) continue;
        const from = [...new Set(deeds.map((d) => d.what))].join(" and ");
        const step = add(
          { ...c, deeds, routine: 0 },
          { kind: "secret", verb: `${s.agent} ${did}`, what: secret === "blocked" ? from : `secrets from ${from}` },
        );
        step.t = deeds[0]!.t;
        delete step.until;
      }
      continue;
    }
    if (dull(c) || c.starter) {
      own.push(c);
      continue;
    }
    const above = c.through || c.ours ? undefined : because(c).find((p) => under.has(p));
    if (above) {
      const step = under.get(above)!;
      step.commands.push(c);
      under.set(c, step);
      continue;
    }
    const unasked = c.upkeep ? { unasked: true } : c.meanwhile && { meanwhile: true };
    const title = c.ours
      ? { kind: "program" as const, verb: "Locksmith", what: "looked for keys left in files on this computer" }
      : c.through
        ? { kind: "program" as const, verb: "Another program ran", what: c.text }
        : c.inside
          ? used(c)
          : { kind: "run" as const, verb: "Ran", what: c.text };
    under.set(c, add(c, { ...title, ...unasked }));
  }
  steps.sort((a, b) => a.t - b.t);
  const kept: Step[] = [];
  for (const step of steps) {
    const was = kept.at(-1);
    const alike = (["kind", "verb", "what", "failed", "unasked", "meanwhile"] as const).every(
      (k) => was?.[k] === step[k],
    );
    // Each start is a sub-agent of its own.
    if (!was || !alike || was.sub?.id !== step.sub?.id || startsOf(step) !== undefined) kept.push(step);
    else {
      was.times = (was.times ?? 1) + 1;
      was.latest = step.t;
      if (step.until === undefined) delete was.until;
      else was.until = step.until;
      for (const c of step.commands) was.commands.push(c);
    }
  }
  for (const step of kept) {
    // Our own app reads many files to look for keys, which its line says.
    const said = (c: Command) => (c.ours ? c.deeds.filter((d) => d.kind !== "read") : c.deeds);
    const deeds = step.commands.flatMap(said).filter((d) => !d.own);
    step.effects = effectsOf(deeds, step.kind === "run" ? "" : step.what);
  }
  const agent = own.find((c) => c.agent) ?? own[0];
  if (agent) {
    const deeds = own.flatMap((c) => c.deeds).filter((d) => !d.own && !d.secretsOf && !d.secret);
    const step: Step = {
      id: "agent",
      t: agent.t,
      kind: "agent",
      verb: "Started",
      what: s.agent || agent.text,
      effects: effectsOf(deeds),
      commands: own,
    };
    // How it started is told once everything since then is loaded. Until then there is only what it did itself.
    if (!s.since) kept.unshift(step);
    else if (step.effects.length > 0) kept.unshift({ ...step, t: s.since, verb: "By", what: `${step.what} itself` });
  }
  if (s.asked)
    kept.unshift({ id: "asked", t: s.from, kind: "asked", verb: "Asked", what: s.asked, effects: [], commands: [] });
  return kept;
}

/** Read without asking, in characters. A longer recording goes on with a button. */
export const AT_ONCE = 6_000_000;

/**
 * Reads a recording from its end back. `tell` hears of every page, so the newest actions show while older ones load. The
 * first time it reads up to `AT_ONCE`; after that, until there is something more to show.
 */
export async function readBack(
  had: Loaded | undefined,
  page: (before?: number) => Promise<Lines>,
  tell: (l: Loaded) => boolean | Promise<boolean>,
): Promise<void> {
  const shown = had && stepsOf(storyOf(had)).length;
  let all = had;
  for (let read = 0; read < AT_ONCE && all?.next !== null;) {
    const got = await page(all?.next ?? undefined);
    all = withOlder(all, got);
    if (!(await tell(all))) return;
    if (shown !== undefined && stepsOf(storyOf(all)).length > shown) return;
    read += got.body.length + 1;
  }
}

/** How long nothing began before each step, when that was long enough to say: the agent waited for its model. */
export function waits(steps: Step[], least = 20): Map<string, number> {
  const out = new Map<string, number>();
  let last = 0;
  for (const s of steps) {
    if (last && s.t - last >= least) out.set(s.id, s.t - last);
    last = Math.max(last, s.until ?? s.t);
  }
  return out;
}

/** The folder most of the files are in, so that a file reads by its name in the project. */
export function folderOf(steps: Step[]): string {
  // Many files are in few folders, so only the folders are taken apart.
  const direct = new Map<string, number>();
  const add = (f: string) => {
    const dir = f.slice(0, Math.max(f.lastIndexOf("/"), f.lastIndexOf("\\")) + 1);
    direct.set(dir, (direct.get(dir) ?? 0) + 1);
  };
  for (const s of steps) {
    if (s.kind === "agent") continue;
    if (s.kind === "file" || s.kind === "read") add(s.what);
    for (const e of s.effects) if (e.kind === "file" || e.kind === "read") e.names.forEach(add);
  }
  let files = 0;
  const inside = new Map<string, number>();
  for (const [folder, many] of direct) {
    if (!/^\/[^/]+\/|^[a-z]:[\\/]/i.test(folder) || /^\/(etc|tmp|run|var|private\/tmp)\//.test(folder)) continue;
    files += many;
    const parts = folder.match(/[^\\/]*[\\/]/g) ?? [];
    let dir = parts[0] ?? "";
    for (const part of parts.slice(1)) {
      dir += part;
      inside.set(dir, (inside.get(dir) ?? 0) + many);
    }
  }
  let best = "";
  for (const [dir, n] of inside) if (n * 3 >= files * 2 && dir.length > best.length) best = dir;
  return best;
}

export interface Itself {
  shown: Effect[];
  files: number;
  sites: number;
}

/**
 * What the agent did in its own process, with no tool call for it. When its tool calls are known (`told`), what it did
 * outside of the project is its own upkeep and comes as numbers. Without them, all of it may be the work.
 */
export function itself(step: Step, folder: string, told: boolean): Itself {
  if (!told || !folder) return { shown: step.effects, files: 0, sites: 0 };
  const apart = (e: Effect) => (e.kind === "file" ? e.names.filter((n) => !n.startsWith(folder)) : e.names);
  const size = (some: Effect[]) => new Set(some.flatMap(apart)).size;
  return {
    shown: step.effects.flatMap((e) => {
      if (e.kind === "secret" || e.kind === "process") return [e];
      const names = e.kind === "file" ? e.names.filter((n) => n.startsWith(folder)) : [];
      return names.length > 0 ? [{ ...e, names }] : [];
    }),
    files: size(step.effects.filter((e) => e.kind === "file")),
    sites: size(step.effects.filter((e) => e.verb === "Reached")),
  };
}

/** The files that the work changed: not what Git and the agent keep for themselves, or what was gone again at once. */
export function filesChanged(steps: Step[], folder: string, told: boolean): number {
  const all = steps.flatMap((s) => [
    ...(s.kind === "file" ? [s.what] : []),
    ...(s.kind === "agent" ? itself(s, folder, told).shown : s.effects)
      .filter((e) => e.kind === "file" && e.verb !== BRIEF)
      .flatMap((e) => e.names),
  ]);
  return new Set(all.filter((f) => !GIT.test(f))).size;
}

/** The files that the work read. Those of the system, of installed packages and of Git are not among the effects. */
export function filesRead(steps: Step[]): number {
  const all = steps.flatMap((s) => [
    ...(s.kind === "read" && s.verb === "Read" ? [s.what] : []),
    ...s.effects
      .filter((e) => (e.kind === "read" && e.verb === "Read") || e.verb === SECRETS.read)
      .flatMap((e) => e.names),
  ]);
  return new Set(all).size;
}

export type Show = "all" | "file" | "network" | "secret" | "failed";

/** The steps with something of this kind that has these words. `deeds` are the ones that matched, when not the step itself did. */
export function find(steps: Step[], show: Show, words: string): { step: Step; deeds?: Deed[] }[] {
  const w = words.trim().toLowerCase();
  const has = (...texts: (string | undefined)[]) => texts.some((x) => x?.toLowerCase().includes(w));
  return steps.flatMap((step) => {
    // What the agent itself did with secrets has steps of its own.
    if (show === "secret" && step.kind === "agent") return [];
    if (show === "failed" && (step.kind === "agent" || !step.commands.some((c) => c.failed))) return [];
    const every = step.commands.flatMap((c) => c.deeds).filter((d) => w !== "" || !d.own);
    const kind = show === "file" || show === "network" || show === "secret";
    const some = kind
      ? every.filter((d) => (show === "secret" ? !!(d.secretsOf || d.maybe || d.secret) : d.kind === show && !d.own))
      : every;
    if (kind && some.length === 0) return [];
    if (!w || has(step.what, ...step.commands.flatMap((c) => [c.text, c.ran, c.startedAs])))
      return [{ step, ...(kind && { deeds: some }) }];
    const deeds = some.filter((d) => has(d.what, d.text, ...(d.secretsOf ?? []), ...(d.maybe ?? [])));
    return deeds.length > 0 ? [{ step, deeds }] : [];
  });
}
