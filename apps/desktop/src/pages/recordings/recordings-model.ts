import type { Lines, Loaded, Page, Row, Story } from "./model/types";
import { again, byTime, finished, inOrder, learn, nothing, type Known } from "./model/learn";
import { countCalls, sources, type Many } from "./model/under";
import { str } from "./model/words";

export * from "./model/words";
export * from "./model/under";
export * from "./model/sub-agents";
export * from "./model/outcomes";
export * from "./model/types";

/** The lines of a page. A line that is not one of a recording is counted, not hidden. */
export function parse(text: string): { rows: Row[]; unread: number } {
  const rows: Row[] = [];
  let unread = 0;
  for (const line of text.split("\n")) {
    if (!line) continue;
    try {
      const r = JSON.parse(line) as Row;
      if (r && typeof r.do === "string" && typeof r.t === "number" && typeof r.pid === "number") rows.push(r);
      else unread++;
    } catch {
      unread++;
    }
  }
  return { rows, unread };
}

const pageOf = (page: Lines, got: ReturnType<typeof parse>, from: number): Page => ({
  from,
  rows: got.rows.length,
  size: page.body.length,
  unread: got.unread,
});

/** What is loaded, with an older page put before it. */
export function withOlder(had: Loaded | undefined, page: Lines): Loaded {
  const got = parse(page.body);
  return {
    rows: had ? [...got.rows, ...had.rows] : got.rows,
    pages: [pageOf(page, got, page.next ?? 0), ...(had?.pages ?? [])],
    start: had?.start ?? parse(page.start?.body ?? "").rows,
    unread: (had?.unread ?? 0) + got.unread,
    next: page.next,
    end: had ? had.end : page.end,
  };
}

/** What is loaded, with what was written since put after it. */
export function withNewer(had: Loaded, page: Lines): Loaded {
  const got = parse(page.body);
  const all: Loaded = {
    ...had,
    rows: [...had.rows, ...got.rows],
    // An empty one begins where nothing is yet, so nothing can be asked for before it.
    pages: page.body ? [...had.pages, pageOf(page, got, had.end ?? 0)] : had.pages,
    unread: had.unread + got.unread,
    end: page.end,
  };
  const telling = tellings.get(had);
  if (telling) {
    // `had` is told anew when somebody asks for it again.
    tellings.delete(had);
    tellings.set(all, telling.add(all, got.rows));
  }
  return all;
}

/** Lines of a recording's beginning that are kept: they name the agent and its process. The server sends 64 KB of it. */
const START = 300;

/** What is loaded without its `n` oldest pages, which can be loaded again. */
export function withoutOldest(had: Loaded, n: number): Loaded {
  const [gone, pages] = [had.pages.slice(0, n), had.pages.slice(n)];
  const rows = gone.reduce((sum, p) => sum + p.rows, 0);
  return {
    ...had,
    rows: had.rows.slice(rows),
    pages,
    start: had.next === null ? had.rows.slice(0, Math.min(START, rows)) : had.start,
    unread: had.unread - gone.reduce((sum, p) => sum + p.unread, 0),
    next: pages[0]!.from,
  };
}

/** The story of what is loaded, for one who changes it. */
export function newStoryOf(l: Loaded): Story {
  const telling = tellings.get(l) ?? new Telling(l);
  tellings.set(l, telling);
  for (const _ of telling.settle());
  return telling.story();
}

/**
 * Makes ready what `storyOf` needs of all lines but the newest, a little at a time, so that a long recording does not hold
 * up the window. `pause` is asked for when it took a while.
 */
export async function settled(l: Loaded, pause: () => Promise<void> = breathe): Promise<void> {
  const telling = tellings.get(l) ?? new Telling(l);
  tellings.set(l, telling);
  let began = performance.now();
  for (const _ of telling.settle()) {
    if (performance.now() - began < SLICE) continue;
    await pause();
    began = performance.now();
  }
}
/** In milliseconds: less than the time between two pictures on the screen. */
export const SLICE = 8;
/** Lets the window draw and hear the user. A timer would wait longer each time. */
export const breathe = () =>
  new Promise<void>((go) => {
    const { port1, port2 } = new MessageChannel();
    port1.onmessage = () => {
      port1.close();
      go();
    };
    port2.postMessage(0);
  });

const stories = new WeakMap<Loaded, Story>();

/** The story of what is loaded. A long recording takes a while to tell, so the same lines are told once. */
export function storyOf(l: Loaded): Story {
  const story = stories.get(l) ?? newStoryOf(l);
  stories.set(l, story);
  return story;
}

/** The lines of what is loaded, by time, and the moment before which some are missing. */
const linesOf = (l: Loaded) =>
  l.next === null
    ? { rows: l.rows, since: 0 }
    : { rows: [...l.start, ...l.rows], since: (l.rows.find((r) => r.t > 0)?.t ?? Infinity) / 1e9 };

/** What the recorder hears of late, such as what the agent's own file says, comes within this time, in nanoseconds. */
const LATE = 60e9;
/** Lines that are told before it is asked whether that took too long. */
const SOME = 500;

/**
 * A recording that goes on, told without telling again what was told: only the lines of the last minute are, because one
 * that comes later can belong before them. It says the same as `tell` does of all lines.
 */
class Telling {
  private known: Known;
  private many: Many = new Map();
  /** Agents that were told to have an answer, before anything said where to take their calls from. */
  private early = new Set<string>();
  /** The lines that are not in `known` yet, in order. */
  private rest: Row[];
  /** The time of the newest line in `known`. */
  private upto = -Infinity;

  constructor(private l: Loaded) {
    const { rows, since } = linesOf(l);
    this.known = nothing(since);
    this.rest = inOrder(rows);
    countCalls(this.rest, this.many);
    this.known.from = sources(this.many);
  }

  /** With these lines after the others. */
  add(l: Loaded, rows: Row[]) {
    this.l = l;
    countCalls(rows, this.many);
    const from = sources(this.many);
    const { story, from: was } = this.known;
    const other = [...from].some(([agent, s]) => (was.has(agent) ? was.get(agent) !== s : this.early.has(agent)));
    const late = rows.some((r) => r.t <= this.upto || (r.do === "recording" && story.commands.length === 0));
    if (this.upto > -Infinity && (other || late)) return Object.assign(this, new Telling(l));
    this.known.from = from;
    this.rest = this.upto > -Infinity ? byTime([...this.rest, ...rows]) : inOrder(linesOf(l).rows);
    return this;
  }

  /** Tells the lines after which nothing can come any more. Stops after some of them each time. */
  *settle() {
    const until = (this.rest.at(-1)?.t ?? 0) - LATE;
    let n = this.rest.findIndex((r) => r.t > until);
    // Lines of one moment stay together.
    if (n < 0) n = 0;
    for (let i = 0; i < n; i += SOME) {
      const some = this.rest.slice(i, Math.min(n, i + SOME));
      for (const r of some) if (r.do === "answer" && !this.known.from.has(str(r.agent))) this.early.add(str(r.agent));
      learn(this.known, some);
      yield;
    }
    if (n === 0) return;
    this.upto = this.rest[n - 1]!.t;
    this.rest = this.rest.slice(n);
  }

  story(): Story {
    const k = again(this.known);
    learn(k, this.rest);
    k.story.unread = this.l.unread;
    k.story.sources = [...new Set(k.from.values())];
    return finished(k);
  }
}
/** Of what is loaded now. One that grew takes it along. */
const tellings = new WeakMap<Loaded, Telling>();

/** All of it at once. */
export function tell(all: Row[], unread = 0, since = 0): Story {
  const k = nothing(since);
  const [rows, many]: [Row[], Many] = [inOrder(all), new Map()];
  countCalls(rows, many);
  k.from = sources(many);
  k.story.sources = [...new Set(k.from.values())];
  k.story.unread = unread;
  learn(k, rows);
  return finished(k);
}
