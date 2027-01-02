// Which call a program ran under.
import type { SubAgent } from "./sub-agents";
import type { Command, Deed, Row, Story } from "./types";
import { str, telling } from "./words";
import { because } from "./outcomes";

/** Where a tool call was told: by the agent's hook, in the file it keeps of its session, or in what went to its model. */
export type Source = "hook" | "log" | "model";
export const source = (r: Row): Source => (r.source === "log" || r.source === "model" ? r.source : "hook");

/** How many calls of each agent came from where. */
export type Many = Map<string, Partial<Record<Source, number>>>;
export function countCalls(rows: Row[], many: Many) {
  for (const r of rows) {
    if (r.do !== "call") continue;
    const [agent, from] = [str(r.agent), source(r)];
    const had = many.get(agent);
    many.set(agent, { ...had, [from]: (had?.[from] ?? 0) + 1 });
  }
}

/** Where to take the calls of each agent from: a call that two of them tell of must not be two (`sources` of the
 * recorder's story.rs). The one that knows most, and what went to a model only when there is nothing else. */
export const sources = (many: Many): Map<string, Source> =>
  new Map(
    [...many].map(([agent, { hook = 0, log = 0 }]) => [
      agent,
      hook + log === 0 ? "model" : hook >= log ? "hook" : "log",
    ]),
  );

/** A tool call, as the agent told of it. */
export interface Call {
  id: string;
  session: string;
  tool: string;
  asks: string[];
  /** When the agent started the hook that told of it. Not every agent waits until its hook has written that down. */
  t: number;
  until: number;
  /** It did not work, as the agent said. */
  bad?: boolean;
  /** The program that called the hook: the agent. Some are started by another program of their package. */
  by?: Command;
  /** The sub-agent that made it, as this call names it, and then as all of them together do. */
  by_sub?: SubAgent;
  sub?: SubAgent;
  /** It starts a sub-agent: the name of that one. */
  starts?: string;
  /** What stands for it on the page. */
  command?: Command;
}

/** Folders where agents keep their settings, logs and sessions. */
const AGENTS_OWN =
  /\/\.(claude|codex|gemini|cursor|cline|copilot|kiro|windsurf|devin)(\.json|\/|$)|\/(\.config|\.local\/(share|state)|\.cache)\/(opencode|cline|cursor|github-copilot|locksmith)\/|^\/proc\/\d+\/|\/locksmith\/calls\/|^(\/private)?\/tmp\/claude-(\d+(\/|$)|\w+-cwd$)|^\/run\/user\/\d+\/cc-socks(\/|$)/i;

/** What the shells of agents read and set up around every command, and the file that keeps what a command prints. */
const SHELLS_OWN =
  /^\/proc\/\d+\/coredump_filter( |$)|\/\.claude\/(shell-snapshots|rm-guard)\/|^(\/private)?\/tmp\/claude-(\w+-cwd|\d+\/.*\/tasks\/\w+\.output)$/;

/** What Claude Code's guard writes while it checks a command: its own view of the project's Git, mostly. */
const GUARDS_OWN = /\/\.claude\/rm-guard\/\w+\/(git-view\.\w+(\/|$)|words$)/;

// Older recorders took the first word for a secret on some computers.
export const HOOK = /(?:locksmith|\[REDACTED\])-agent-audit(\.exe)?"? hook /;
/** The other hook of ours, which asks whether the agent may do something. */
const SMITH = /(^|[\s/\\])smith(\.exe)?"? hook [\w-]+ \w+$/;
/** Some agents only take a script as their hook, which then calls ours. */
export const SHELL = /^(\/\S+\/)?(ba|da|z)?sh( |$)/;

/** Devices, and what macOS and npm keep for the programs that run: written by all of them, and nothing the agent made. The
 * server leaves the same out of what a recording is found by (`changed` in recording_finds.rs). */
export const SYSTEMS_OWN =
  /^(\/dev\/|\/proc\/|\/private\/var\/(folders|db)\/|\/var\/folders\/|\/System\/|(\/Users\/[^/]+)?\/Library\/Caches\/)|[\\/](\.npm|npm-cache)[\\/]_(logs|cacache)([\\/]|$)/;

/** Programs whose code 1 is an answer: nothing was found, the files differ. */
export const answersNo = (text: string) =>
  /^(\S*\/)?(e|f|z|p)?(grep|rg|diff|cmp|test|\[|which)(\s|$)|^(\S*\/)?git\b.*\s(--quiet|--exit-code|check-ignore|grep)\b/.test(
    text,
  );

/** What a shell was really asked to run: agents put the command inside a longer one that sets the shell up. */
export function inner(text: string): string {
  const asked = /(?:^|\s)eval '((?:[^']|'\\''|'"'"')+)'\s*(?:\\?<\s*\/dev\/null|&&|$)/.exec(text)?.[1];
  if (asked && text.includes("shell-snapshots")) return asked.replaceAll(/'\\''|'"'"'/g, "'");
  return /^(?:\/\S+\/)?(?:ba|z|da)?sh (?:-l?c|-c -l) ([^]+)$/.exec(text)?.[1] ?? text;
}

/** The words of a call that can be found again in what happened: of what it left out, the hook puts the name in brackets. */
function wordsOf({ asks }: Call): string[] {
  const words = asked.get(asks) ?? asks.map((a) => a.trim()).filter((a) => a.length > 1 && !/^\([\w-]+\)$/.test(a));
  asked.set(asks, words);
  return words;
}
const asked = new WeakMap<string[], string[]>();

/** What the hook puts behind words it cut off. */
const CUT = /… \(\d+ more bytes\)$/;
/** A shell takes the quotes away before a program sees them. */
function bare(s: string): string {
  const had = bares.of.get(s);
  if (had !== undefined) return had;
  const is = s
    .replaceAll(/["'\\]/g, "")
    .replaceAll(/\s+/g, " ")
    .trim();
  keep(bares, s, is, s.length + is.length);
  return is;
}

/** What was found out about a text. A recording that goes on asks the same of the same commands each time. */
interface Kept<T> {
  of: Map<string, T>;
  /** About how much it holds, in characters: a command can be as long as a file. */
  size: number;
}
const MOST_KEPT = 8_000_000;
function keep<T>(kept: Kept<T>, text: string, what: T, size: number) {
  if (kept.size + size > MOST_KEPT) {
    kept.of.clear();
    kept.size = 0;
  }
  kept.of.set(text, what);
  kept.size += size;
}
const bares: Kept<string> = { of: new Map(), size: 0 };

/** A command as a person writes it: `git status` for `C:\Program Files\Git\bin\git.exe status`, and `npm test` for the
 * program of Node that npm is (`as_written` of the recorder's story.rs). */
function written(text: string): string {
  const all = text.replaceAll("\\", "/").replaceAll('"', "");
  const [, name, rest] = (/^[a-z]:\/(?:.*?\/)?([^/]*?)\.exe(.*)$/is.exec(all) ??
    /^(?:\S*\/)?([^\s/]+)( .*)$/s.exec(all) ??
    []) as string[];
  if (name === undefined || rest === undefined) return text;
  const npm = name === "node" && /\/(npm|npx)-cli\.js(.*)$/s.exec(rest);
  return npm ? `${npm[1]}${npm[2]}` : `${name}${rest}`;
}

/** Whether a command has these words, as whole words: "ls" is not in "tools.js". `curl.exe` is `curl`. */
function says(text: string, words: string): boolean {
  const known = said.of.get(text);
  let is = known?.get(words);
  if (is !== undefined) return is;
  is = has(text, words) || has(written(text), words.replace(/^(\S+)\.exe(?=\s|$)/i, "$1"));
  // Both are held once, however many calls ask for however many commands. A pair is about this much.
  keep(said, text, (said.of.get(text) ?? new Map<string, boolean>()).set(words, is), known ? 64 : 64 + text.length);
  return is;
}
const said: Kept<Map<string, boolean>> = { of: new Map(), size: 0 };
function has(text: string, words: string): boolean {
  const [all, some] = [bare(text), bare(words.replace(CUT, ""))];
  if (!some) return false;
  const letter = (c: string | undefined) => !!c && /[\w-]/.test(c);
  for (let at = all.indexOf(some); at >= 0; at = all.indexOf(some, at + 1)) {
    const before = letter(some[0]) && letter(all[at - 1]);
    const after = !CUT.test(words) && letter(some.at(-1)) && letter(all[at + some.length]);
    if (!before && !after) return true;
  }
  return false;
}

/** Whether a command is these words and nothing else. */
const is = (text: string, words: string) => bare(text) === bare(words);

/** Whether a call named what the agent then did itself: that very file or address, and not one that only begins or ends
 * with the same letters. */
function names(d: Deed, words: string): boolean {
  const [what, all] = [d.what, words.replace(/^(Add File|Update File|Delete File|Move to): /, "")].map((s) =>
    s.replaceAll("\\", "/").replace(/^\.\//, ""),
  ) as [string, string];
  if (what === all || what.endsWith(`/${all}`) || what.endsWith(` ${all}`)) return true;
  // A file under a longer name for a moment, a change with what changed behind it, or a page of the site.
  return what.startsWith(all) && (/[/]$/.test(all) || /^[ ./:(]/.test(what.slice(all.length)));
}

/** `Map.groupBy`, which the webview of the oldest macOS that the app runs on does not have. */
export function grouped<K, T>(all: T[], key: (x: T) => K): Map<K, T[]> {
  const of = new Map<K, T[]>();
  for (const x of all) {
    const had = of.get(key(x));
    if (had) had.push(x);
    else of.set(key(x), [x]);
  }
  return of;
}

/** Finds the calls that ran at a moment without going over all of them: there are thousands, and as many moments. */
function whileRunning(calls: Call[]): (t: number) => Call[] {
  const open = calls.filter((c) => c.until === Infinity);
  const ended = calls.filter((c) => c.until < Infinity).sort((a, b) => a.t - b.t);
  /** When the last of the calls up to each one ended: before that moment there is nothing more to find. */
  const ends: number[] = [];
  for (const c of ended) ends.push(Math.max(ends.at(-1) ?? 0, c.until));
  return (t) => {
    const now = open.filter((c) => c.t <= t);
    let [from, to] = [0, ended.length];
    while (from < to) {
      const mid = (from + to) >> 1;
      if (ended[mid]!.t <= t) from = mid + 1;
      else to = mid;
    }
    for (let i = from - 1; i >= 0 && ends[i]! >= t; i--) if (ended[i]!.until >= t) now.push(ended[i]!);
    return now;
  };
}

/** Puts what happened under the tool calls that asked for it (`Story::above` of the recorder). */
export function under(story: Story, calls: Call[], hooks: Set<Command>) {
  if (calls.length === 0) return;
  story.hooked = true;
  // Agents give no answer for a call they refuse: it ended when the next one began.
  const next = new Map<string, { t: number; answered: boolean }>();
  for (const c of [...calls].reverse()) {
    const [after, answered] = [next.get(c.session), c.until < Infinity];
    if (!answered && after?.answered) c.until = after.t;
    next.set(c.session, { t: c.t, answered });
  }
  const callers = new Set(calls.flatMap((c) => c.by ?? []));
  for (const c of story.commands) {
    if (c.agent && callers.size > 0 && !callers.has(c))
      Object.assign(c, { agent: undefined, upkeep: true, starter: true });
    else if (!c.agent && callers.has(c)) Object.assign(c, { agent: true, startedAs: c.text, text: story.agent });
  }
  // Before the first call that is loaded, the one that asked for a command may be missing.
  const known = story.since ? (calls.find((c) => c.t >= story.since!)?.t ?? Infinity) : 0;
  const running = whileRunning(calls);
  const boss = (c: Command | undefined): Command | undefined => (!c || c.agent ? c : boss(c.parent));
  /** The call that fits best, and none when two do as well: which of them it was cannot be known. */
  const only = (all: Call[], fits: (c: Call) => number): Call | "none" | undefined => {
    const best = Math.max(0, ...all.map(fits));
    let some = best > 0 ? all.filter((c) => fits(c) === best) : [];
    if (some.length === 0) return undefined;
    // Whether one without an answer still ran is not known. One with an answer did.
    if (some.some((c) => c.until < Infinity)) some = some.filter((c) => c.until < Infinity);
    else some = some.filter((c) => c.t === Math.max(...some.map((x) => x.t)));
    return some.length === 1 ? some[0] : "none";
  };
  const ids = grouped(calls, (x) => x.id);
  const byId = (c: Command) => ids.get(c.forCall!)?.find((x) => !x.by || x.by === c.parent);
  // The recorder's own hook is no part of a call. What else the script of a hook starts is told: somebody may have
  // changed that script.
  const ours = (c: Command) =>
    HOOK.test(c.text) || SMITH.test(c.text) || hooks.has(c) || (hooks.has(c.parent!) && c.text === "cat");
  const told = new Map<Command, Call | undefined>();
  const callOf = (c: Command): Call | undefined => {
    if (c.agent) return undefined;
    if (told.has(c)) return told.get(c);
    told.set(c, undefined);
    const now = running(c.t).filter((x) => !x.by || x.by === boss(c));
    // What a command starts is that command's, whatever else runs at that moment.
    let call = c.parent && callOf(c.parent);
    // What the agent itself started says which call it is for. A program further down could make that up.
    if (!call && c.parent?.agent && c.forCall) call = byId(c);
    // `npm test -- --watch` has the words of `npm test` too: the call with the most words is meant.
    const fits = (x: Call) => Math.max(0, ...wordsOf(x).map((w) => (says(c.text, w) ? bare(w).length : 0)));
    if (!call) {
      const best = only(now, fits);
      if (best === "none") return undefined;
      call = best;
    }
    if (!call && (c.parent?.agent || hooks.has(c.parent!)) && now.length === 1 && !ours(c)) {
      call = now[0];
      c.meanwhile = true;
    }
    told.set(c, call);
    if (call) {
      c.conversation = call.session;
      if (call.sub) c.sub = call.sub;
    }
    return call;
  };
  const gone = new Set<Command>();
  // The work of these calls was found by its words, so what else ran at that moment is the agent's own.
  const found = new Set(
    story.commands.flatMap((c) => {
      const call = callOf(c);
      return call && wordsOf(call).some((w) => says(c.text, w)) ? [call] : [];
    }),
  );
  for (const c of story.commands) {
    if (c.agent) continue;
    for (const d of c.deeds)
      if (
        SHELLS_OWN.test(d.what) &&
        (d.kind === "read" || GUARDS_OWN.test(d.what) || /^(\/private)?\/(proc|tmp)\//.test(d.what)) &&
        !telling(d)
      )
        d.own = true;
  }
  const started = grouped(story.commands, (c) => c.parent);
  for (const c of story.commands) {
    const call = callOf(c);
    if (c.agent) continue;
    // Claude Code asks its guard for deleting before every command.
    const guard = /\/\.claude\/rm-guard\/\S+\/rm -f$/.test(c.text) && c.deeds.every((d) => d.own);
    const beside =
      call &&
      found.has(call) &&
      (c.parent?.agent || c.parent?.upkeep) &&
      !(c.forCall && byId(c) === call) &&
      !wordsOf(call).some((w) => says(c.text, w));
    if (!call && c.t < known) continue;
    if (!call && hooks.has(c.parent!) && !ours(c)) {
      c.meanwhile = true;
      continue;
    }
    if (!call || guard || beside) {
      c.upkeep = true;
      for (const d of c.deeds) if (d.kind !== "network" && !telling(d) && AGENTS_OWN.test(d.what)) d.own = true;
      continue;
    }
    const asked = wordsOf(call)[0];
    if (!call.command) {
      // One that only ran at that moment is shown beside the call, not as what was asked.
      if (asked && !says(c.text, asked) && byId(c) !== call) continue;
      call.command = c;
      c.tool = call.tool;
      if (call.starts !== undefined) c.starts = call.starts;
      if (call.id) c.call = call.id;
      if (call.until < Infinity) c.until = call.until;
      if (asked && !is(c.text, asked)) c.ran = c.text;
      // Words that were cut off say less than the command itself.
      if (asked && !CUT.test(asked)) c.text = asked;
      else delete c.ran;
    } else if (asked && says(c.text, asked) && (is(c.text, asked) || /snapshot/i.test(c.text))) {
      // The shell and the one program it ran are one thing to a reader.
      const into = call.command;
      for (const d of c.deeds) into.deeds.push(d);
      into.routine += c.routine;
      if (c.failed) into.failed = c.failed;
      for (const x of started.get(c) ?? []) x.parent = into;
      gone.add(c);
    }
  }
  // What the agent did in its own process for a tool: reading and editing files, mostly.
  const agents = story.commands.filter((c) => c.agent);
  const added: Command[] = [];
  for (const call of calls) {
    if (call.command) continue;
    const words = wordsOf(call);
    call.command = {
      id: story.commands.length + added.length,
      pid: (call.by ?? agents[0])?.pid ?? 0,
      t: call.t,
      ...(call.until < Infinity && { until: call.until }),
      text: words[0] ?? "",
      tool: call.tool,
      ...(call.id && { call: call.id }),
      inside: true,
      ...(call.bad && { failed: "Failed" }),
      conversation: call.session,
      ...(call.sub && { sub: call.sub }),
      ...(call.starts !== undefined && { starts: call.starts }),
      parent: call.by ?? agents[0],
      deeds: [],
      routine: 0,
    };
    added.push(call.command);
  }
  for (const c of story.commands) {
    const call = told.get(c)?.command;
    if (call?.inside && c.parent?.agent) c.parent = call;
  }
  for (const agent of agents)
    agent.deeds = agent.deeds.filter((d) => {
      const best = only(
        running(d.t).filter((c) => !c.by || c.by === agent),
        (c) => Math.max(0, ...wordsOf(c).map((w) => (names(d, w) ? w.length : 0))),
      );
      const call = best === "none" ? undefined : best;
      call?.command?.deeds.push(d);
      if (!call && d.kind !== "network" && !telling(d) && AGENTS_OWN.test(d.what)) d.own = true;
      return !call;
    });
  story.commands = [...story.commands.filter((c) => !gone.has(c)), ...added].sort((a, b) => a.t - b.t);
}

/** Commands whose shell read the same file, from which on it is the shell's own and not the command's. */
const EVERY_TIME = 3;
/** Marks the secrets that a shell reads as it starts: the user's profile loads them, and no command asked for them. */
export function startups(story: Story): void {
  const by = new Map<string, Map<Command, Deed[]>>();
  for (const c of story.commands) {
    if (c.agent || c.through) continue;
    for (const d of c.deeds) {
      if (d.secret !== "read" || !d.shell) continue;
      const name = d.what.split(/[\\/]/).at(-1)!;
      if ([c, ...because(c)].some((x) => !x.agent && x.text.includes(name))) continue;
      const of = by.get(d.what) ?? new Map<Command, Deed[]>();
      by.set(d.what, of.set(c, [...(of.get(c) ?? []), d]));
    }
  }
  for (const of of by.values()) if (of.size >= EVERY_TIME) for (const d of [...of.values()].flat()) d.startup = true;
}

/** What an agent was asked, from the words it was started with: the first sentence that belongs to no other option. */
export function request(args: string[]): string | undefined {
  return args.find(
    (a, i) =>
      i > 0 &&
      /\s/.test(a.trim()) &&
      !/^[-{[]/.test(a) &&
      (!args[i - 1]!.startsWith("-") ||
        /^(-p|--print|--prompt|--message|-m|-i|-y|--yolo|--full-auto)$/.test(args[i - 1]!)),
  );
}
