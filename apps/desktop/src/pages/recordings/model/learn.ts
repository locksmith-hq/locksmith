// Turning rows into deeds and commands, one row at a time.
import type { Command, Deed, Row, Story, Word } from "./types";
import {
  HOOK,
  SHELL,
  SYSTEMS_OWN,
  answersNo,
  inner,
  request,
  source,
  startups,
  type Call,
  type Source,
  under,
} from "./under";
import { because, calledBy } from "./outcomes";
import { nameSubAgents, saidOfSubAgents } from "./sub-agents";
import {
  HELD,
  each,
  heldIn,
  here,
  list,
  many,
  num,
  onlyTheTime,
  place,
  routine,
  say,
  str,
  telling,
  type Said,
  EARLIER,
} from "./words";

export const byTime = (rows: Row[]) => rows.sort((a, b) => a.t - b.t);

/** By time. How the recording began comes first: one that goes on from another can be told of what was done before it. */
export function inOrder(all: Row[]): Row[] {
  const rows = byTime([...all]);
  const at = rows.findIndex((r) => r.do === "recording");
  if (at < 1) return rows;
  const [began] = rows.splice(at, 1);
  return [{ ...began!, t: Math.min(began!.t, rows.find((r) => r.t > 0)?.t ?? Infinity) }, ...rows];
}

/** The last of them for which this holds. */
function newest(deeds: Deed[], is: (d: Deed) => boolean): Deed | undefined {
  for (let i = deeds.length - 1; i >= 0; i--) if (is(deeds[i]!)) return deeds[i];
  return undefined;
}

/** What the lines so far say, before what happened is put under the tool calls that asked for it. */
export interface Known {
  story: Story;
  since: number;
  /** Whether the lines are still those from before `since`. */
  before: boolean;
  /** The command a process belongs to now, and whether it only came with the process that started it. */
  at: Map<number, { command: Command; inherited: boolean }>;
  calls: Call[];
  /** What the other sources of the same agent say of them. */
  others: Call[];
  /** The ones without an answer yet, and what names each call. */
  open: Set<Call>;
  named: { has: (name: string) => boolean; add: (name: string) => unknown };
  from: Map<string, Source>;
  /** The call each new process was started for, until its command is known. */
  ids: Map<number, string>;
  /** The processes that became the Locksmith app, and when. */
  ours: Map<number, number>;
  /** The scripts that called the recorder's hook, which said so itself. */
  hooks: Set<Command>;
  /** The newest deed of a command about one thing. */
  last: { get: (key: string) => Deed | undefined; set: (key: string, deed: Deed) => unknown };
}

export const nothing = (since: number): Known => ({
  story: {
    agent: "",
    platform: "",
    from: 0,
    to: 0,
    ended: false,
    running: 0,
    commands: [],
    hooked: false,
    sources: [],
    conversations: [],
    talk: [],
    lost: 0,
    elsewhere: 0,
    unread: 0,
    ...(since > 0 && { since }),
  },
  since,
  before: since > 0,
  at: new Map(),
  calls: [],
  others: [],
  open: new Set(),
  named: new Set(),
  from: new Map(),
  ids: new Map(),
  ours: new Map(),
  hooks: new Set(),
  last: new Map(),
});

/** The same again, for more lines and for `finished`, which leave `k` as it is. */
export function again(k: Known): Known {
  const deeds = new Map<Deed, Deed>();
  const deed = (d: Deed): Deed => {
    const copy = { ...d };
    deeds.set(d, copy);
    return copy;
  };
  // The id of a command is its place among them until they are `finished`.
  const commands = k.story.commands.map((c): Command => ({ ...c, deeds: c.deeds.map(deed) }));
  const now = (c: Command) => commands[c.id]!;
  for (const c of commands) if (c.parent) c.parent = now(c.parent);
  const calls = new Map(k.calls.map((c) => [c, { ...c, ...(c.by && { by: now(c.by) }) }]));
  const [named, last] = [new Set<string>(), new Map<string, Deed>()];
  return {
    ...k,
    story: { ...k.story, commands, conversations: [...k.story.conversations], talk: [...k.story.talk] },
    at: new Map([...k.at].map(([pid, x]) => [pid, { ...x, command: now(x.command) }])),
    calls: [...calls.values()],
    others: k.others.map((c) => ({ ...c })),
    open: new Set([...k.open].map((c) => calls.get(c)!)),
    // These two are long, and few of them are asked for.
    named: { has: (name) => named.has(name) || k.named.has(name), add: (name) => named.add(name) },
    last: {
      get: (key) => {
        const had = last.get(key);
        const was = had ? undefined : k.last.get(key);
        if (!was) return had;
        // One that `swapped` took out is in no command, and is copied all the same.
        const copy = deeds.get(was) ?? deed(was);
        last.set(key, copy);
        return copy;
      },
      set: (key, d) => last.set(key, d),
    },
    ids: new Map(k.ids),
    ours: new Map(k.ours),
    hooks: new Set([...k.hooks].map(now)),
  };
}

/** Two hooks tell of one prompt within this time, in seconds. */
const TWICE = 2;
/** A message from a Claude project, as recorders once kept it: the tags around it, and hardly ever the user's words. */
const WRAPPED = /^\s*<(wake|relay|coordinator-relay|project_claude_message)[ >]/;

/** Adds what the next lines say. They are in order, and none is from before those that `k` knows. */
export function learn(k: Known, rows: Row[]) {
  const { story, since, at, calls, open, named, from, ids, ours, hooks, last } = k;
  /** The agent whose hook this is: the nearest program above it that is no shell. */
  const caller = (r: Row): { by?: Command; t: number } => {
    const hook = at.get(r.pid)?.command;
    // Told by the agent itself, with a time in milliseconds.
    if (source(r) !== "hook") return { by: hook, t: r.t / 1e9 - 0.001 };
    let t = r.t / 1e9;
    for (const c of hook ? [hook, ...because(hook)] : []) {
      if (!HOOK.test(c.text) && !SHELL.test(c.text)) return { by: c, t };
      hooks.add(c);
      t = c.t;
    }
    return { t: r.t / 1e9 };
  };
  const begin = (r: Row, text: string, more: Partial<Command> = {}): Command => {
    const command: Command = {
      id: story.commands.length,
      pid: r.pid,
      t: r.t / 1e9,
      text,
      deeds: [],
      routine: 0,
      ...(r.linked === true && { linked: true }),
      ...more,
    };
    story.commands.push(command);
    at.set(r.pid, { command, inherited: false });
    return command;
  };
  const of = (r: Row) =>
    at.get(r.pid)?.command ??
    (since > 0
      ? begin(r, EARLIER, str(r.program) ? { program: calledBy(str(r.program)) } : {})
      : begin(r, `Process ${r.pid}`));
  const add = (c: Command, t: number, d: Said) => {
    // Opening, saving and what was in it are one thing to a reader, and so is doing the same again.
    // What a program does during another call is another thing.
    const key = `${c.id} ${calls.length} ${d.verb === "Created" ? "Wrote" : d.verb} ${d.what}`;
    const same = last.get(key);
    // Two different texts to the same address are two things.
    if (!same || (d.text !== undefined && same.text !== undefined && same.text !== d.text)) {
      const deed: Deed = { ...d, t: t / 1e9, times: 1 };
      last.set(key, deed);
      c.deeds.push(deed);
      return;
    }
    if (d.secretsOf) same.secretsOf = [...new Set([...(same.secretsOf ?? []), ...d.secretsOf])];
    if (d.maybe) same.maybe = [...new Set([...(same.maybe ?? []), ...d.maybe])];
    if (d.held) same.held = d.kind === "network" ? each([...(same.held ?? []), ...d.held]) : d.held;
    if (d.listed) same.listed = [...(same.listed ?? []), ...d.listed];
    if (d.text !== undefined) same.text = d.text;
    if (d.bytes !== undefined) same.bytes = d.bytes;
    else if (same.verb === d.verb && d.text === undefined) same.times++;
  };
  /** A file that was written under another name first is one thing to a reader: the file. */
  const swapped = (c: Command, from: string, path: string): boolean => {
    if (!from.startsWith(path)) return false;
    const was = newest(c.deeds, (d) => d.what === from && ["Created", "Wrote"].includes(d.verb));
    if (!was) return false;
    c.deeds.splice(c.deeds.lastIndexOf(was), 1);
    add(c, was.t * 1e9, { ...was, verb: "Wrote", what: path });
    return true;
  };
  for (const r of rows) {
    if (k.before && r.t / 1e9 >= since) {
      k.before = false;
      // The answers to these calls are among the missing lines.
      for (const c of calls) c.until = Math.min(c.until, since);
      open.clear();
    }
    if (r.t > 0) {
      story.from ||= r.t / 1e9;
      story.to = r.t / 1e9;
    }
    switch (r.do) {
      case "recording":
        story.agent = str(r.agent);
        story.platform = str(r.platform);
        begin(r, story.agent, { agent: true });
        break;
      case "start":
        at.set(num(r.child), { command: of(r), inherited: true });
        ids.delete(num(r.child));
        break;
      case "args": {
        const was = at.get(r.pid);
        if (was?.command.agent && !was.inherited && was.command.startedAs === undefined) {
          was.command.startedAs = list(r.args).join(" ");
          story.asked ??= request(list(r.args));
          break;
        }
        // A process that turns into another program keeps the one that started it.
        const parent = was && (was.inherited || was.command.agent ? was.command : was.command.parent);
        const forCall = ids.get(r.pid);
        begin(r, inner(list(r.args).join(" ")) || `Process ${r.pid}`, {
          parent,
          ...(forCall && { forCall }),
          ...(ours.get(r.pid) === r.t && { ours: true }),
        });
        break;
      }
      case "for_call": {
        ids.set(r.pid, str(r.id));
        const was = at.get(r.pid);
        if (was && !was.inherited) was.command.forCall = str(r.id);
        break;
      }
      case "picked_up":
        if (r.followed) begin(r, str(r.program), { through: str(r.path), parent: at.get(num(r.written_by))?.command });
        break;
      case "ours": {
        const was = at.get(r.pid);
        // Its command line comes next, unless the agent did not start it. A shell can turn into it, which is not it.
        if (was && !was.inherited && was.command.t === r.t / 1e9) was.command.ours = true;
        ours.set(r.pid, r.t);
        // A recording that goes on from another says it of a program that already ran.
        if (!was) begin(r, str(r.path), { ours: true });
        break;
      }
      case "end": {
        const was = at.get(r.pid);
        if (was && !was.inherited) was.command.until = r.t / 1e9;
        if (was && !was.inherited && !was.command.agent && (num(r.code) !== 0 || num(r.signal) !== 0))
          if (num(r.signal) || num(r.code) !== 1 || !answersNo(was.command.text))
            was.command.failed = num(r.signal)
              ? `Stopped by signal ${num(r.signal)}`
              : `Failed with code ${num(r.code)}`;
        at.delete(r.pid);
        break;
      }
      case "call": {
        const [id, session, tool] = [str(r.id), str(r.session), str(r.tool)];
        const told = saidOfSubAgents(r);
        if (from.get(str(r.agent)) !== source(r)) {
          k.others.push({ id, session, tool, asks: list(r.asks), t: r.t / 1e9, until: Infinity, ...told });
          break;
        }
        const asked = caller(r);
        // An agent with two hooks (the computer's and the person's own) says everything twice.
        const name = JSON.stringify([id, session]);
        if (id && named.has(name)) break;
        named.add(name);
        const call = { id, session, ...asked, tool, asks: list(r.asks), until: Infinity, ...told };
        calls.push(call);
        open.add(call);
        break;
      }
      case "answer": {
        if ((from.get(str(r.agent)) ?? source(r)) !== source(r)) break;
        const [id, session, tool] = [str(r.id), str(r.session), str(r.tool)];
        const { t } = caller(r);
        for (const c of open) {
          if (c.session !== session || (id ? c.id !== id : c.tool !== tool)) continue;
          // The same program may tell of both.
          c.until = source(r) !== "hook" ? r.t / 1e9 + 0.001 : t > c.t ? t : r.t / 1e9;
          c.bad = r.ok === false;
          open.delete(c);
          break;
        }
        break;
      }
      case "prompt":
      case "reply": {
        caller(r);
        const word: Word = {
          t: r.t / 1e9,
          by: r.do === "prompt" ? "user" : "agent",
          text: r.do === "prompt" && WRAPPED.test(str(r.text)) ? "" : str(r.text),
          ...(num(r.chars) > 0 && { chars: num(r.chars) }),
          ...(r.automatic === true && { automatic: true }),
          session: str(r.session),
        };
        // An agent with two hooks (the computer's and the person's own) says everything twice.
        const twice = story.talk
          .slice(-4)
          .some(
            (w) =>
              word.t - w.t < TWICE &&
              w.by === word.by &&
              w.text === word.text &&
              w.chars === word.chars &&
              w.session === word.session,
          );
        if (!twice) story.talk.push(word);
        break;
      }
      case "session":
        if (str(r.session)) story.conversations.push({ t: r.t / 1e9, id: str(r.session) });
        break;
      case "gap":
        story.lost += num(r.lost);
        break;
      case "stays":
        story.elsewhere += num(r.lines);
        break;
      case "summary":
        story.ended = true;
        story.running = num(r.still_running);
        // It counts all of them, the gaps included.
        story.lost = Math.max(story.lost, num(r.lost));
        break;
      case "content": {
        const [kind, verb] = HELD[str(r.of)] ?? [];
        const holds = list(r.holds);
        const held = heldIn(r.secrets);
        if (!kind || !verb || (kind === "read" && routine(str(r.name)))) break;
        add(of(r), r.t, {
          kind,
          verb,
          what: str(r.name),
          bytes: num(r.bytes),
          ...(str(r.text) && { text: str(r.text) }),
          ...(holds.length > 0 && !here(str(r.name)) && !onlyTheTime(r) && { secretsOf: holds }),
          ...(held.length > 0 && { held }),
        });
        break;
      }
      case "may_send": {
        const held = heldIn(r.secrets);
        add(of(r), r.t, {
          kind: "network",
          verb: "May have sent to",
          what: place(r),
          maybe: list(r.holds),
          ...(held.length > 0 && { held }),
        });
        break;
      }
      case "left_secrets": {
        const [c, what, held] = [of(r), str(r.path), heldIn(r.secrets)];
        const wrote = newest(c.deeds, (d) => d.kind === "file" && d.what === what && d.verb !== "Deleted");
        if (wrote) wrote.held = held;
        else add(c, r.t, { kind: "file", verb: "Wrote", what, held });
        break;
      }
      case "secret_read": {
        const [c, what] = [of(r), str(r.path)];
        if (r.refused && str(r.by)) {
          add(c, r.t, { kind: "read", verb: "Blocked from reading", what, secret: "blocked" });
          break;
        }
        if (r.refused) {
          add(c, r.t, { kind: "read", verb: "Tried to read", what, secret: "refused" });
          break;
        }
        // The line of the read itself came first, unless it was too fast to be written down.
        const read = newest(c.deeds, (d) => d.verb === "Read" && d.what === what);
        const more = {
          secret: "read" as const,
          ...(SHELL.test(str(r.program)) && { shell: true }),
          ...(r.temporary === true && { temporary: true }),
        };
        if (read) Object.assign(read, more);
        else add(c, r.t, { kind: "read", verb: "Read", what, ...more });
        break;
      }
      default: {
        if (r.do === "read" && routine(str(r.path))) of(r).routine++;
        else if (r.do === "rename" && swapped(of(r), str(r.from), str(r.path))) break;
        else {
          const listed = r.do === "many_files" && str(r.names) ? { listed: [str(r.names)] } : {};
          if (r.do === "many_files" && num(r.read)) {
            const [what, read] = [str(r.path), num(r.read)];
            if (routine(`${what}/`)) of(r).routine += read;
            else add(of(r), r.t, { kind: "read", verb: `Read ${many(read, "file")} in`, what, ...listed });
          }
          const d = say(r);
          if (d) Object.assign(d, listed);
          // The names that did not fit in the row with the numbers.
          else if (listed.listed && !num(r.read))
            for (const reads of [true, false]) {
              const of_it = (x: Deed) => !!x.listed && x.what === r.path && (x.kind === "read") === reads;
              const was = newest(of(r).deeds, of_it);
              if (was) was.listed = [...was.listed!, ...listed.listed];
            }
          if (d?.kind === "file" && SYSTEMS_OWN.test(d.what)) d.own = true;
          if (d) add(of(r), r.t, d);
        }
      }
    }
  }
}

/** The story, once all lines are told. It changes what is known, so nothing can be told after it. */
export function finished({ story, calls, others, hooks, since }: Known): Story {
  nameSubAgents(calls, others);
  under(story, calls, hooks);
  startups(story);
  if (since > 0) {
    // A secret that was read or left is told whenever it was.
    const kept = (d: Deed) => d.t >= since || telling(d);
    story.commands = story.commands.filter((c) => c.agent || c.t >= since || c.deeds.some(kept));
    for (const c of story.commands) if (c.agent) c.deeds = c.deeds.filter(kept);
    story.from = Math.min(since, story.to);
    delete story.asked;
    story.talk = story.talk.filter((w) => w.t >= since);
  }
  return story;
}
