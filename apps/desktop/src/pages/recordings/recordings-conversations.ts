// A conversation of an agent with its user, by the id the agent itself gives it. It is what the lists show and what a page
// is about: an agent can begin another one while it runs, and take one up again in a later run. The recorder writes one
// recording for each run and says in it which conversation the agent works on. Nothing here guesses: a recording that does
// not say is shown as one of its own. No React in here.
import {
  SLICE,
  because,
  breathe,
  newStoryOf,
  settled,
  storyOf,
  withNewer,
  withOlder,
  withoutOldest,
  type Command,
  type Lines,
  type Loaded,
  type Story,
} from "./recordings-model";
import type { Others, Sent } from "./recordings-state";
import { AT_ONCE, readBack, stepsOf, type Step } from "./recordings-steps";
import type { Match } from "./recordings-search";

/** A row of `GET /v1/recordings`: what one recording has of one conversation. */
export interface Part {
  id: string;
  computer_id: string;
  /** None when the agent did not say. `count`: how many the recording has. */
  conversation: { body: string; count: number } | null;
  /** What the agent or the user calls the conversation. Not every agent writes that down. */
  title?: string | null;
  lines: number;
  changed_at: string | null;
  cut_at: string | null;
  began_at: string;
  last_at: string;
  secret_reads: string[];
  secret_tries: string[];
  secret_blocks: string[];
  secret_sent_to: string[];
  /** Among the reads: the temporary files into which a secret was copied and that were deleted since. A server does not say. */
  secret_temporary?: string[];
  /** The files whose secrets were sent out, and where to. A server does not say. */
  secret_sent?: Sent[];
  /** The sites that secrets may have been sent to, where what is sent cannot be read. */
  secret_maybe?: string[];
  /** What programs did with secrets that the agent installed and did not start. A server does not tell them apart. */
  secret_others?: Others[];
  /** What the user asked and which tools the agent called, together. A server does not count them. */
  calls?: number;
  /** Events that are not in it, because the computer was too busy. A server does not count them. */
  lost?: number;
  /** Sites it reached in all recordings of the conversation, the most frequent first. */
  site_names?: string[];
  matches?: Match[];
}

/** The newest run, with what all of them did. */
export type Conversation<P extends Part = Part> = P & {
  key: string;
  runs: P[];
  /** How long the runs took, in milliseconds: not the time between them. */
  worked: number;
  /** The same since it was started last. */
  ran: number;
  /** When the agent was started last. One that runs for long has several recordings, each going on where one was full. */
  started: number;
};

/** What names a row, in a link too. */
export const partOf = (p: Part) => (p.conversation ? `${p.id}:${p.conversation.body}` : p.id);
const keyOf = (p: Part) => (p.conversation ? `${p.computer_id}:${p.conversation.body}` : p.id);
/** Two recordings that are not further apart than this are of one run. */
const GOES_ON = 60_000;

/** From when to when the agent ran, the newest first. */
function spansOf(runs: Part[]): { from: number; to: number }[] {
  const all: { from: number; to: number }[] = [];
  const times = runs.map((p) => ({ from: Date.parse(p.began_at), to: Date.parse(p.last_at) }));
  for (const t of times.sort((a, b) => b.from - a.from)) {
    const next = all.at(-1);
    if (next && next.from - t.to <= GOES_ON) Object.assign(next, { from: t.from, to: Math.max(next.to, t.to) });
    else all.push(t);
  }
  return all;
}

/** The recording and the conversation that a link names. */
export function named(link: string): { id: string; conversation?: string } {
  const at = link.indexOf(":");
  return at < 0 ? { id: link } : { id: link.slice(0, at), conversation: link.slice(at + 1) };
}

/** The runs of what a link names, among the rows that the server has for it. The same id on another computer is another
 * conversation: a copy of the agent's files. */
export function runsOf<P extends Part>(rows: P[], link: string): P[] {
  const { id, conversation } = named(link);
  const one = rows.find((r) => r.id === id && (!conversation || r.conversation?.body === conversation));
  return one ? rows.filter((r) => keyOf(r) === keyOf(one)) : [];
}

const both = (a: string[], b: string[]) => [...new Set([...a, ...b])];
/** Of each program one, with all it did. */
const joined = (all: Others[]): Others[] =>
  [...new Set(all.map((o) => o.by))].map((by) => {
    const of = all.filter((o) => o.by === by);
    const every = (key: "reads" | "tries" | "blocks") => [...new Set(of.flatMap((o) => o[key]))];
    return { by, reads: every("reads"), tries: every("tries"), blocks: every("blocks") };
  });
/** Each file once, with every site it went to. */
const sentOf = (all: Sent[]): Sent[] =>
  [...new Set(all.map((s) => s.from))].map((from) => ({
    from,
    to: [...new Set(all.filter((s) => s.from === from).flatMap((s) => s.to))],
  }));
const earlier = (a: string, b: string) => (Date.parse(b) < Date.parse(a) ? b : a);
const later = (a: string, b: string) => (Date.parse(b) > Date.parse(a) ? b : a);

/** The conversations of these rows, the one whose newest run began last first. The rows come with the newest recording
 * first, but those of one recording in any order: an agent that stays open has many conversations in it. */
export function conversationsOf<P extends Part>(parts: P[]): Conversation<P>[] {
  const all = new Map<string, Conversation<P>>();
  for (const p of parts) {
    const key = keyOf(p);
    const had = all.get(key);
    if (!had) {
      all.set(key, { ...p, key, runs: [p], worked: 0, ran: 0, started: 0 });
      continue;
    }
    // Files and sites are counted over all runs already.
    const matches = [...(had.matches ?? []), ...(p.matches ?? [])].filter(
      (m, i, of) => of.findIndex((x) => x.kind === m.kind && x.body === m.body) === i,
    );
    Object.assign(had, {
      runs: [...had.runs, p],
      title: had.title ?? p.title,
      lines: had.lines + p.lines,
      ...(had.calls !== undefined && p.calls !== undefined && { calls: had.calls + p.calls }),
      ...((had.lost || p.lost) && { lost: (had.lost ?? 0) + (p.lost ?? 0) }),
      changed_at: had.changed_at ?? p.changed_at,
      cut_at: had.cut_at ?? p.cut_at,
      began_at: earlier(had.began_at, p.began_at),
      last_at: later(had.last_at, p.last_at),
      secret_reads: both(had.secret_reads, p.secret_reads),
      secret_tries: both(had.secret_tries, p.secret_tries),
      secret_blocks: both(had.secret_blocks, p.secret_blocks),
      secret_sent_to: both(had.secret_sent_to, p.secret_sent_to),
      ...((had.secret_temporary || p.secret_temporary) && {
        secret_temporary: both(had.secret_temporary ?? [], p.secret_temporary ?? []),
      }),
      ...((had.secret_maybe || p.secret_maybe) && {
        secret_maybe: both(had.secret_maybe ?? [], p.secret_maybe ?? []),
      }),
      ...((had.secret_sent || p.secret_sent) && {
        secret_sent: sentOf([...(had.secret_sent ?? []), ...(p.secret_sent ?? [])]),
      }),
      ...((had.secret_others || p.secret_others) && {
        secret_others: joined([...(had.secret_others ?? []), ...(p.secret_others ?? [])]),
      }),
      ...(matches.length > 0 && { matches: matches.slice(0, 3) }),
    });
  }
  for (const c of all.values()) {
    const spans = spansOf(c.runs);
    c.worked = spans.reduce((n, s) => n + s.to - s.from, 0);
    c.started = spans[0]!.from;
    c.ran = spans[0]!.to - spans[0]!.from;
  }
  return [...all.values()].sort((a, b) => b.started - a.started);
}

/** What of a run was done in one conversation: what its tool calls did, which say of which conversation they are, and the
 * rest by the conversation the agent worked on at that moment. */
function within(l: Loaded, part: Pick<Part, "conversation" | "began_at" | "last_at">): Story {
  if (!part.conversation || part.conversation.count < 2) return storyOf(l);
  const s = newStoryOf(l);
  const id = part.conversation.body;
  const known = new Set(s.conversations.map((c) => c.id));
  // Which one it was before the first line that says so is only known when nothing is missing in between.
  const told = s.conversations.filter((c) => !s.since || c.t >= s.since);
  const [from, to] = [Date.parse(part.began_at) / 1000, Date.parse(part.last_at) / 1000];
  const then = (t: number): boolean => {
    const now = told.filter((c) => c.t <= t).at(-1) ?? (s.since ? undefined : told[0]);
    return now ? now.id === id : t >= from && t <= to;
  };
  const ours = (c: Command): boolean => {
    if (c.conversation && known.has(c.conversation)) return c.conversation === id;
    const above = because(c).find((p) => p.conversation && known.has(p.conversation));
    return above ? above.conversation === id : then(c.t);
  };
  const commands = s.commands.flatMap((c) => {
    if (!c.agent) return ours(c) ? [c] : [];
    // The agent itself is in all of them.
    c.deeds = c.deeds.filter((d) => then(d.t));
    return [c];
  });
  const talk = s.talk.filter((w) => (known.has(w.session) ? w.session === id : then(w.t)));
  const story = { ...s, commands, talk };
  story.from = Math.max(s.from, from);
  story.to = Math.min(s.to, to);
  if (!then(s.from)) delete story.asked;
  return story;
}

/** What is loaded of a conversation, the newest run first. */
export type Read = Loaded[];

/** Whether there is more to load. */
export const isMore = (had: Read | undefined, runs: Part[]) =>
  !!had && (had.length < runs.length || had.at(-1)!.next !== null);

/** Steps that fill a page. An agent that was only opened and closed again has two or three. */
const ENOUGH = 100;

/** Reads a conversation from its end back, one run after the other, as `readBack` does one. */
export async function readOn(
  had: Read,
  runs: Part[],
  page: (id: string, before?: number) => Promise<Lines>,
  tell: (all: Read) => boolean | Promise<boolean>,
): Promise<void> {
  let all = had;
  do {
    const goesOn = all.length > 0 && all.at(-1)!.next !== null;
    const at = goesOn ? all.length - 1 : all.length;
    const run = runs[at];
    if (!run) return;
    const newer = all.slice(0, at);
    let on = true;
    await readBack(
      goesOn ? all[at] : undefined,
      (before) => page(run.id, before),
      async (l) => {
        all = [...newer, l];
        on = await tell(all);
        return on;
      },
    );
    if (!on) return;
  } while (all.at(-1)!.next === null && toldOf(all, runs).steps.length < ENOUGH);
}

/** What is loaded grows to this while an agent goes on, in characters. The first read can end a page above `AT_ONCE`. */
const TOO_MUCH = AT_ONCE * 1.5;

/** What is loaded, without its oldest actions once it is too much for the memory and for what is drawn. "Load more" reads on
 * from the end of the list, so nothing may be missing before that. */
function bounded(read: Read): Read {
  const sizes = (l: Loaded) => l.pages.reduce((sum, p) => sum + p.size, 0);
  let size = read.reduce((sum, l) => sum + sizes(l), 0);
  if (size <= TOO_MUCH) return read;
  const all = [...read];
  while (size > AT_ONCE) {
    const last = all.at(-1)!;
    let n = 0;
    while (n < last.pages.length - 1 && size > AT_ONCE) size -= last.pages[n++]!.size;
    if (size > AT_ONCE && all.length > 1) {
      size -= last.pages[n]!.size;
      all.pop();
      continue;
    }
    if (n > 0) all[all.length - 1] = withoutOldest(last, n);
    break;
  }
  return all;
}

/** Whether nothing was added between these two answers of the list. */
const same = (a: Part, b: Part) =>
  a.lines === b.lines && a.last_at === b.last_at && a.changed_at === b.changed_at && a.cut_at === b.cut_at;

/**
 * What was loaded, brought up to date with what the list says of its runs now: the lines written since, and a run that
 * began since. Undefined when there is nothing new. The oldest actions go when it gets too much, unless the user `asked`
 * for older ones.
 */
export async function readNew<P extends Part>(
  had: { runs: P[]; read: Read; asked?: boolean },
  listed: P[],
  page: (id: string, after?: number) => Promise<Lines>,
): Promise<{ runs: P[]; read: Read } | undefined> {
  const now = new Map(listed.map((p) => [partOf(p), p]));
  const known = new Set(had.runs.map(partOf));
  const newest = Date.parse(had.runs[0]!.began_at);
  const began = listed.filter((p) => !known.has(partOf(p)) && Date.parse(p.began_at) > newest);
  const grown = had.runs.map((p) => {
    const is = now.get(partOf(p));
    return is && !same(p, is) ? is : undefined;
  });
  if (began.length === 0 && !grown.some(Boolean)) return undefined;
  const read: Read = [];
  const runs = [...began, ...had.runs.map((p, i) => grown[i] ?? p)];
  for (const p of began) {
    const newest = withOlder(undefined, await page(p.id));
    read.push(newest);
    // One that is longer than a page goes on from there, and only then what was before it: nothing is left out between.
    if (newest.next !== null) return { runs, read };
  }
  for (const [i, loaded] of had.read.entries()) {
    let all = loaded;
    if (grown[i])
      for (let at: number | null | undefined = all.end; at != null;) {
        const got = await page(grown[i].id, at);
        all = withNewer(all, got);
        at = got.next;
      }
    read.push(all);
  }
  return { runs, read: had.asked ? read : bounded(read) };
}

/** The runs without the tool calls that stand in two of them: a recording that got too long goes on in a new one, and the
 * agent's own file can tell of a call again there. The one that has its command stays, or else the first. */
function once(all: Story[]): Story[] {
  const by = new Map<string, Command>();
  const again = new Set<Command>();
  for (const s of all)
    for (const c of s.commands) {
      if (!c.call) continue;
      const id = `${c.conversation} ${c.call}`;
      const had = by.get(id);
      if (!had) by.set(id, c);
      else if (c.inside || had.inside) {
        const [stays, goes] = c.inside ? [had, c] : [c, had];
        again.add(goes);
        by.set(id, stays);
      }
    }
  if (again.size === 0) return all;
  return all.map((s) => {
    const commands = s.commands.filter((c) => !again.has(c) || c.deeds.length > 0);
    return commands.length === s.commands.length ? s : { ...s, commands };
  });
}

/** The steps of all that is loaded, the oldest first, and one story of it for the figures. */
interface Told {
  story: Story;
  steps: Step[];
  /** How many seconds the runs took, without the time between them. */
  worked: number;
}
/** What the page shows was told for it before, by `ready`. */
const tolds = new WeakMap<Read, { runs: Part[]; told: Told }>();

export function toldOf(had: Read, runs: Part[]): Told {
  const known = tolds.get(had);
  if (known?.runs === runs) return known.told;
  const telling = parts(had, runs);
  for (;;) {
    const next = telling.next();
    if (next.done) return next.value;
  }
}

/** Tells it a part at a time and lets the window draw in between, so that `toldOf` has it at once. */
export async function ready(had: Read, runs: Part[], pause = breathe): Promise<void> {
  for (const l of had) await settled(l, pause);
  const telling = parts(had, runs);
  for (let began = performance.now(); ;) {
    const next = telling.next();
    if (next.done) return void tolds.set(had, { runs, told: next.value });
    if (performance.now() - began < SLICE) continue;
    await pause();
    began = performance.now();
  }
}

function* parts(had: Read, runs: Part[]): Generator<void, Told> {
  const each: Story[] = [];
  for (const [i, l] of had.entries()) {
    each.push(within(l, runs[i]!));
    yield;
  }
  const all = once(each.reverse());
  const [first, last] = [all[0], all.at(-1)];
  if (!first || !last)
    return { story: storyOf({ rows: [], pages: [], start: [], unread: 0, next: null }), steps: [], worked: 0 };
  const worked = all.reduce((n, s) => n + s.to - s.from, 0);
  const steps: Step[] = [];
  for (const [i, s] of all.entries()) {
    const those = stepsOf(s);
    // Each run has one step with these ids.
    for (const x of those) steps.push(i === all.length - 1 ? x : { ...x, id: `${all.length - 1 - i} ${x.id}` });
    yield;
  }
  if (all.length === 1) return { story: first, steps, worked };
  const story: Story = {
    ...last,
    from: first.from,
    commands: all.flatMap((s) => s.commands),
    hooked: all.some((s) => s.hooked),
    sources: [...new Set(all.flatMap((s) => s.sources))],
    conversations: all.flatMap((s) => s.conversations),
    talk: all.flatMap((s) => s.talk),
    lost: all.reduce((n, s) => n + s.lost, 0),
    elsewhere: all.reduce((n, s) => n + s.elsewhere, 0),
    unread: all.reduce((n, s) => n + s.unread, 0),
  };
  delete story.since;
  if (first.since) story.since = first.since;
  delete story.asked;
  if (first.asked) story.asked = first.asked;
  return { story, steps, worked };
}
