// What a recording of an agent says (recordings.tsx): its lines, as the recorder on the computer wrote them, turned
// into the commands the agent ran and what each one did. The kinds of line are those of
// `agent-audit/crates/agent-audit-core/src/row.rs`; a kind this file does not know is left out, never an error.

/** One line of a recording. */
export interface Row {
  /** Nanoseconds since 1970, UTC. */
  t: number;
  pid: number;
  do: string;
  [key: string]: unknown;
}

type Kind = "file" | "read" | "network" | "process";

/** A secret that was in a file or in what was sent: which one, never its value. */
export interface Held {
  /** What the file calls it, or else what kind of key it is. */
  name: string;
  /** The file it came from, when that is another one. */
  from?: string;
  line?: number;
}

/** One thing a command did, in words. */
export interface Deed {
  /** In seconds. */
  t: number;
  kind: Kind;
  verb: string;
  what: string;
  /** What the file or the connection held, its secrets already taken out on the computer. */
  text?: string;
  bytes?: number;
  /** The files whose secrets were in it: a secret left the computer. */
  secretsOf?: string[];
  /** The files whose secrets may have been in it: the program had them, and what it sent could not be read. */
  maybe?: string[];
  /** The secrets that were in it. */
  held?: Held[];
  /** The file holds secrets, and the command read it, was refused, or was stopped by Locksmith. */
  secret?: "read" | "refused" | "blocked";
  /** The file was a temporary one, into which a secret was copied. */
  temporary?: boolean;
  /** A shell read it by itself. */
  shell?: boolean;
  /** Shells of the agent read it each time they start, whatever they run. */
  startup?: boolean;
  times: number;
  /** The packed names of files that were only counted: `namesOf` reads them. */
  listed?: string[];
  /** A file the agent keeps for itself, which no tool call asked for. */
  own?: boolean;
}

/** A command, from its start to its end, with what it did itself. */
export interface Command {
  id: number;
  pid: number;
  t: number;
  /** When it ended, or its tool call did, once that is known. */
  until?: number;
  text: string;
  /** What really ran, when that is not the words the tool was asked with. */
  ran?: string;
  /** The command that started it. */
  parent?: Command;
  /** The agent itself, not something it ran. */
  agent?: boolean;
  /** A program of the agent's package that only starts it. */
  starter?: boolean;
  /** How the agent was started, with its request when that was given there. */
  startedAs?: string;
  /** It was not started by the agent: it opened this file, which the agent wrote. */
  through?: string;
  /** Its name, when it began before what is loaded and its command line is not known. */
  program?: string;
  /** The agent did not start it, as the recorder says, also when the line that names it (`through`) is not loaded. */
  linked?: boolean;
  /** It is the Locksmith app itself, by its signature: what it reads is not reported as read secrets. */
  ours?: boolean;
  /** The tool the agent called for it, when its hooks said so. */
  tool?: string;
  /** The agent did it in its own process: reading or editing a file, mostly. */
  inside?: boolean;
  /** The agent's own housekeeping: no tool call asked for it. */
  upkeep?: boolean;
  /** It ran while one tool call did, whose words do not name it: it may be that call's, or the agent's own. */
  meanwhile?: boolean;
  /** The id of the tool call it was started for, when the agent puts that in its environment. */
  forCall?: string;
  /** The id of the tool call that it stands for. */
  call?: string;
  /** How it failed; a command that ended well has none. */
  failed?: string;
  /** The conversation of the tool call it belongs to, by the agent's own id. */
  conversation?: string;
  deeds: Deed[];
  /** Files of the system and of installed packages it read. */
  routine: number;
}

/** What the user wrote or the agent answered: how it begins, secrets already taken out on the computer. */
export interface Word {
  /** In seconds. */
  t: number;
  by: "user" | "agent";
  /** Empty in recordings from before the recorder kept it. */
  text: string;
  /** How long all of a prompt was, in characters. */
  chars?: number;
  /** The agent's own program wrote this prompt, to tell of work that ended for instance. */
  automatic?: boolean;
  /** The conversation, by the agent's own id. */
  session: string;
}

export interface Story {
  agent: string;
  platform: string;
  /** In seconds. */
  from: number;
  to: number;
  /** What the agent was asked to do, when that was given as it was started. */
  asked?: string;
  /** Whether the recording has its last line. */
  ended: boolean;
  /** Programs that were still running then: more than none means that recording stopped before they did. */
  running: number;
  commands: Command[];
  /** Whether anything said which tools the agent called. Without that nobody can say what is housekeeping. */
  hooked: boolean;
  /** Where the tool calls come from. */
  sources: Source[];
  /** Which conversation the agent worked on from when on, by the agent's own id. In seconds. */
  conversations: { t: number; id: string }[];
  /** Prompts and final answers, in order. */
  talk: Word[];
  /** Actions that were too fast to be written down. */
  lost: number;
  /** Lines that only the computer has: a server gets the ones about a secret. */
  elsewhere: number;
  /** Lines that could not be read. */
  unread: number;
  /** What came before this moment is not loaded, so the story leaves it out. In seconds. */
  since?: number;
}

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

/** A page of a recording, read from its end back: the newest first, then what `next` comes before. */
export interface Lines {
  body: string;
  next: number | null;
  /** How the recording began: with the newest page of one that has more. */
  start?: { body: string };
  /** Where what is written after it begins. */
  end?: number;
}

/** One answer among the `rows`: where it begins, which is what the older ones come before, and what it added. */
interface Page {
  from: number;
  rows: number;
  /** In characters. */
  size: number;
  unread: number;
}

/** What is loaded of a recording: its end, and as much before that as was asked for. */
export interface Loaded {
  rows: Row[];
  /** What the rows came in, the oldest first. */
  pages: Page[];
  /** The first lines, which name the agent and its process, while they are not part of `rows`. */
  start: Row[];
  unread: number;
  next: number | null;
  /** Where what is written after it begins. */
  end?: number;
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

/** A program whose beginning is not loaded, so nobody knows its name yet. */
export const EARLIER = "a program that started earlier";

const SYSTEM =
  /^(\/(usr|lib|lib64|bin|sbin|proc|sys|dev|run|nix\/store|snap|system|library|opt\/homebrew|private\/var\/db)\/|\/etc\/(ld\.so|ssl\/|alternatives\/|nsswitch\.conf|host\.conf|gai\.conf|locale|localtime)|c:\/(windows|program files|program files \(x86\))\/)/;
const PACKAGES =
  /\/(node_modules|site-packages|dist-packages|__pycache__|\.cache|\.npm|(library|share)\/pnpm|pnpm\/store|\.pnpm-store|\.yarn|\.bun\/install|\.cargo\/(registry|git)|\.rustup|go\/pkg\/mod|\.m2\/repository|\.gradle\/caches|library\/caches|\.git\/objects|appdata\/local\/microsoft|\.nvm\/versions|\.pyenv\/versions)\//;

/** Among those, the ones that hold secrets: a program that reads them says a lot. */
const SECRET =
  /^\/run\/secrets\/|^\/proc\/[^/]+\/environ$|^\/etc\/ssl\/private\/|\/\.cache\/(.*\/)?(token|credentials)[^/]*$/;

/** Files every program reads by the hundred, which say nothing about the agent (`routine` of the recorder). */
export function routine(path: string): boolean {
  const p = path.replaceAll("\\", "/").toLowerCase();
  return !SECRET.test(p) && (SYSTEM.test(p) || PACKAGES.test(p));
}

/** The agent chose these words: characters that turn the reading direction or hide text are shown, not obeyed. */
export const plain = (s: string) =>
  // Nearly every text has none of them, which is quick to see.
  USUAL.test(s)
    ? s
    : s.replace(
        // oxlint-disable-next-line no-control-regex -- these are the characters it is about
        /[\u0000-\u0008\u000b-\u001f\u007f-\u009f\u00ad\u061c\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff\u{e0000}-\u{e007f}]/gu,
        "\ufffd",
      );
const USUAL = /^[\t\n -~]*$/;

const str = (v: unknown) => (typeof v === "string" ? plain(v) : "");
const num = (v: unknown) => (typeof v === "number" ? v : 0);
const list = (v: unknown) => (Array.isArray(v) ? v.map(str) : []);
const heldIn = (v: unknown): Held[] =>
  (Array.isArray(v) ? (v as Row[]) : []).map((s) => ({
    name: str(s.name) || str(s.kind) || "a secret",
    ...(str(s.from) && { from: str(s.from) }),
    ...(num(s.line) > 0 && { line: num(s.line) }),
  }));
/** "line 3 of /p/.env", or as much of it as is known. */
export const whereIs = ({ from, line }: Held) => [line && `line ${line}`, from].filter(Boolean).join(" of ");
/** Each once. */
const each = (all: Held[]) => [...new Map(all.map((h) => [JSON.stringify([h.name, h.from, h.line]), h])).values()];
const place = (r: Row) => (r.host ? `${str(r.host)} (${str(r.to)})` : str(r.to));

/** Programs of the same computer talking to each other, its own name server included, and connections to nowhere. */
const near = (r: Row) => /^(unix:|address family |127\.0\.0\.\d+:53$)/.test(str(r.to));

/** Whether the other side is this computer, so that nothing left it. The address says so: the name beside it is the program's own word. As
 * `here` of the recorder's names.rs. */
export const here = (name: string) =>
  /^((localhost|127\.\d+\.\d+\.\d+)(:\d+)?|::1|\[::1\](:\d+)?)$/i.test(/ \(([^()]*)\)$/.exec(name)?.[1] ?? name);

/** 2026-12-31, in nanoseconds since 1970. */
const FIXED = 1_798_675_200e9;
/** Whether Chrome only asked Google for the time. Older recordings call that a secret that was sent: `only_the_time` of names.rs says why. */
const onlyTheTime = (r: Row) =>
  r.t < FIXED &&
  str(r.name).startsWith("clients2.google.com:80") &&
  str(r.text).startsWith("GET /time/1/current?") &&
  // What was cut off could have held one.
  !str(r.text).endsWith("…") &&
  !str(r.text)
    .replace(/[?&]cup2(key|hreq)=[^&\s]*/g, "")
    .includes("[REDACTED]");

type Said = Omit<Deed, "t" | "times">;

/** It is about secrets, so a reader must see it whatever else is left out. */
const telling = (d: Deed) => !!d.secretsOf || !!d.maybe || !!d.secret || !!d.held;

/** What a line says, for the lines that are about a file, the network or another program. */
const many = (n: number, of: string) => `${n.toLocaleString("en")} ${of}${n === 1 ? "" : "s"}`;

function say(r: Row): Said | undefined {
  const path = str(r.path);
  const file = (verb: string, what = path): Said => ({ kind: "file", verb, what });
  const net = (verb: string, what: string): Said => ({ kind: "network", verb, what });
  switch (r.do) {
    case "read":
      return { kind: "read", verb: "Read", what: path };
    case "create":
      return file("Created");
    case "open_write":
    case "saved":
      return { ...file("Wrote"), ...(typeof r.size === "number" && { bytes: r.size }) };
    // What a program did with very many files: the first were told by name.
    case "many_files": {
      const [files, deleted, other] = [num(r.files), num(r.deleted), num(r.other)];
      const all = [
        ...(files ? [`wrote ${many(files, "file")}`] : []),
        ...(deleted ? [`deleted ${many(deleted, "file")}`] : []),
        ...(other ? [`made ${many(other, "other change")}`] : []),
      ];
      if (!all.length) return undefined;
      const said = [all.slice(0, -1).join(", "), all.at(-1)].filter(Boolean).join(" and ");
      return file(`${said.charAt(0).toUpperCase()}${said.slice(1)} in`);
    }
    case "delete":
      return file("Deleted");
    case "rename":
      return file("Renamed", `${str(r.from)} to ${path}`);
    case "mkdir":
      return file("Created folder");
    case "rmdir":
      return file("Deleted folder");
    case "link":
    case "symlink":
      return file("Linked");
    case "mknod":
      return file("Created device");
    case "change":
      return file("Changed", `${path} (${list(r.what).join(", ")})`);
    case "connect":
      return near(r) ? undefined : net("Connected to", place(r));
    case "send":
      return near(r) ? undefined : net("Sent to", place(r));
    case "listen":
      return near(r) ? undefined : net("Listened on", str(r.to));
    case "lookup":
      return net("Looked up", str(r.name));
    case "signal":
      if (num(r.target) === r.pid) return undefined;
      return { kind: "process", verb: "Signaled", what: `process ${num(r.target)} (signal ${num(r.signal)})` };
    default:
      return undefined;
  }
}

const HELD: Record<string, [Kind, string]> = {
  read: ["read", "Read"],
  saved: ["file", "Wrote"],
  sent: ["network", "Sent to"],
  received: ["network", "Received from"],
};

/** Where a tool call was told: by the agent's hook, in the file it keeps of its session, or in what went to its model. */
export type Source = "hook" | "log" | "model";
const source = (r: Row): Source => (r.source === "log" || r.source === "model" ? r.source : "hook");

/** How many calls of each agent came from where. */
type Many = Map<string, Partial<Record<Source, number>>>;
function countCalls(rows: Row[], many: Many) {
  for (const r of rows) {
    if (r.do !== "call") continue;
    const [agent, from] = [str(r.agent), source(r)];
    const had = many.get(agent);
    many.set(agent, { ...had, [from]: (had?.[from] ?? 0) + 1 });
  }
}

/** Where to take the calls of each agent from: a call that two of them tell of must not be two (`sources` of the
 * recorder's story.rs). The one that knows most, and what went to a model only when there is nothing else. */
const sources = (many: Many): Map<string, Source> =>
  new Map(
    [...many].map(([agent, { hook = 0, log = 0 }]) => [
      agent,
      hook + log === 0 ? "model" : hook >= log ? "hook" : "log",
    ]),
  );

/** A tool call, as the agent told of it. */
interface Call {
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
const HOOK = /(?:locksmith|\[REDACTED\])-agent-audit(\.exe)?"? hook /;
/** The other hook of ours, which asks whether the agent may do something. */
const SMITH = /(^|[\s/\\])smith(\.exe)?"? hook [\w-]+ \w+$/;
/** Some agents only take a script as their hook, which then calls ours. */
const SHELL = /^(\/\S+\/)?(ba|da|z)?sh( |$)/;

/** Devices, and what macOS and npm keep for the programs that run: written by all of them, and nothing the agent made. The
 * server leaves the same out of what a recording is found by (`changed` in recording_finds.rs). */
const SYSTEMS_OWN =
  /^(\/dev\/|\/proc\/|\/private\/var\/(folders|db)\/|\/var\/folders\/|\/System\/|(\/Users\/[^/]+)?\/Library\/Caches\/)|[\\/](\.npm|npm-cache)[\\/]_(logs|cacache)([\\/]|$)/;

/** Programs whose code 1 is an answer: nothing was found, the files differ. */
const answersNo = (text: string) =>
  /^(\S*\/)?(e|f|z|p)?(grep|rg|diff|cmp|test|\[|which)(\s|$)|^(\S*\/)?git\b.*\s(--quiet|--exit-code|check-ignore|grep)\b/.test(
    text,
  );

/** What a shell was really asked to run: agents put the command inside a longer one that sets the shell up. */
function inner(text: string): string {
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
function grouped<K, T>(all: T[], key: (x: T) => K): Map<K, T[]> {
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
function under(story: Story, calls: Call[], hooks: Set<Command>) {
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
    if (call) c.conversation = call.session;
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
function startups(story: Story): void {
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
function request(args: string[]): string | undefined {
  return args.find(
    (a, i) =>
      i > 0 &&
      /\s/.test(a.trim()) &&
      !/^[-{[]/.test(a) &&
      (!args[i - 1]!.startsWith("-") ||
        /^(-p|--print|--prompt|--message|-m|-i|-y|--yolo|--full-auto)$/.test(args[i - 1]!)),
  );
}

const byTime = (rows: Row[]) => rows.sort((a, b) => a.t - b.t);

/** By time. How the recording began comes first: one that goes on from another can be told of what was done before it. */
function inOrder(all: Row[]): Row[] {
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
interface Known {
  story: Story;
  since: number;
  /** Whether the lines are still those from before `since`. */
  before: boolean;
  /** The command a process belongs to now, and whether it only came with the process that started it. */
  at: Map<number, { command: Command; inherited: boolean }>;
  calls: Call[];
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

const nothing = (since: number): Known => ({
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
  open: new Set(),
  named: new Set(),
  from: new Map(),
  ids: new Map(),
  ours: new Map(),
  hooks: new Set(),
  last: new Map(),
});

/** The same again, for more lines and for `finished`, which leave `k` as it is. */
function again(k: Known): Known {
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

/** Adds what the next lines say. They are in order, and none is from before those that `k` knows. */
function learn(k: Known, rows: Row[]) {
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
        if (from.get(str(r.agent)) !== source(r)) break;
        const [id, session, asked] = [str(r.id), str(r.session), caller(r)];
        // An agent with two hooks (the computer's and the person's own) says everything twice.
        const name = JSON.stringify([id, session]);
        if (id && named.has(name)) break;
        named.add(name);
        const call = { id, session, ...asked, tool: str(r.tool), asks: list(r.asks), until: Infinity };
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
          text: str(r.text),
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
function finished({ story, calls, hooks, since }: Known): Story {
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

export interface Counts {
  places: number;
  /** Secrets that were sent somewhere. */
  secrets: number;
  /** Files with secrets that were read. */
  secretsRead: number;
  /** Files with secrets that something tried to read and could not. */
  secretsRefused: number;
  /** Files with secrets, and credentials, that Locksmith kept from the agent. */
  secretsBlocked: number;
}

/** What came of a file: the last word on it, however often it was written. */
export interface Outcome {
  path: string;
  verb: string;
  /** It was made and is gone again, all by the same command: a file for a moment. */
  brief: boolean;
}

/** One outcome for each file. Git and editors write a new file and put it in the place of the old one. */
export function outcomes(deeds: Deed[]): Outcome[] {
  const all = new Map<string, string[]>();
  const did = (path: string, verb: string) => {
    const had = all.get(path);
    if (had) had.push(verb);
    else all.set(path, [verb]);
  };
  const files = deeds.filter((d) => d.kind === "file" && !d.secret);
  for (const d of [...files].sort((a, b) => a.t - b.t)) {
    // What was changed about it stands behind the name.
    if (d.verb === "Changed") did(d.what.replace(/ \([^()]*\)$/, ""), d.verb);
    else if (d.verb === "Renamed") {
      const [from, to] = d.what.split(" to ") as [string, string | undefined];
      if (to && MADE.test(all.get(from)?.[0] ?? "")) {
        all.delete(from);
        did(to, "Wrote");
      } else did(d.what, d.verb);
    } else did(d.what, d.verb);
  }
  return [...all].map(([path, verbs]) => {
    const [made, gone] = [MADE.test(verbs[0]!), verbs.at(-1)!.startsWith("Deleted")];
    const verb = made ? verbs[0]! : gone ? verbs.at(-1)! : new Set(verbs).size === 1 ? verbs[0]! : "Changed";
    return { path, verb, brief: made && gone };
  });
}
const MADE = /^(Created|Linked)/;

/** Git's own files, which say nothing one by one. */
export const GIT = /([\\/]\.git)([\\/].*)?$/;

const deedsOf = (s: Story) => s.commands.flatMap((c) => (dull(c) ? [] : c.deeds.filter((x) => !x.own)));

/** The sites and addresses that were reached, the most frequent first. */
export function placesOf(s: Story): string[] {
  const places = new Map<string, number>();
  for (const d of deedsOf(s)) {
    if (d.kind !== "network" || ["Looked up", "Listened on"].includes(d.verb) || here(d.what)) continue;
    const name = d.what.split(" (")[0]!;
    places.set(name, (places.get(name) ?? 0) + d.times);
  }
  return [...places].sort(([a, m], [b, n]) => n - m || (a < b ? -1 : 1)).map(([name]) => name);
}

/** The figures over the list. A place is a site or an address, however often it was reached. */
export function count(s: Story): Counts {
  const read = new Set<string>();
  const refused = new Set<string>();
  const blocked = new Set<string>();
  let secrets = 0;
  for (const d of deedsOf(s)) {
    if (d.secretsOf) secrets++;
    if (d.secret) ({ read, refused, blocked })[d.secret].add(d.what);
  }
  return {
    places: placesOf(s).length,
    secrets,
    secretsRead: read.size,
    secretsRefused: refused.size,
    secretsBlocked: blocked.size,
  };
}

/** What led to a command, the nearest first: the commands that started it, up to the agent. */
export function because(c: Command): Command[] {
  const up: Command[] = [];
  for (let p = c.parent; p && !up.includes(p); p = p.parent) up.push(p);
  return up;
}

/** The agent's own files, and what programs only read. */
const minor = (d: Deed) =>
  d.own ||
  d.kind === "read" ||
  d.verb === "Looked up" ||
  // What git keeps for itself, but not its hooks and settings, which make it run other things.
  /[\\/]\.git([\\/](objects|refs|logs|index|cline)\b.*|[\\/](HEAD|ORIG_HEAD|FETCH_HEAD|COMMIT_EDITMSG)(\.lock)?)?$/.test(
    d.what,
  );

/** What a user calls a program: an app by its name, anything else by its file. As `called` of `local.rs`. */
export const calledBy = (path: string): string =>
  /([^/]+)\.app(\/|$)/.exec(path)?.[1] ?? path.split(/[\\/]/).at(-1) ?? path;

/** The program that the agent installed and did not start, when this is what it did. */
export function otherOf(c: Command): string | undefined {
  const other = [c, ...because(c)].find((x) => x.through);
  return other && calledBy(other.through!);
}

/** Whether a command is the agent's housekeeping and did nothing that a person must see. */
export const dull = (c: Command): boolean => !!c.upkeep && !c.through && c.deeds.every((d) => minor(d) && !telling(d));
