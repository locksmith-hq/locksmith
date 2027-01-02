// The list of recordings, read from this computer and from the workspace.
import { partOf, runsOf, toldOf, type Conversation, type Part } from "./recordings-conversations";
import { api, call, messageOf, remembered } from "../../lib/bridge";
import { type Lines, withOlder } from "./recordings-model";
import { missingIn, tracesOf, type Named, type Summary, type Trace } from "./traces";
import { agentOf } from "./recordings-table";
import { useEffect, useMemo, useRef, useState } from "react";
import { type components, unwrap } from "@locksmith/sdk";
import { Alert, AlertDescription } from "@locksmith-hq/ui/alert";
import { SECRETS } from "./recordings-state";
import type { FilterValue } from "@locksmith-hq/ui/filter-bar";
import { didOf, sinceOf, type Looking } from "./recordings-search";
import { type Topic, useRead } from "../../lib/read";

/** What the list of recordings changes with: more was written on this computer. */
export const NEWS: Topic[] = ["recordings"];
/** The server lists this many recordings at a time. */
const LISTED = 200;

/** What was recorded of an agent on this computer. Times are milliseconds since 1970. */
export interface Recorded {
  /** The conversation, which several can be of. */
  id: string;
  /** The agent's name, as the Agents page has it. */
  agent: string;
  /** Where it was started; empty when that is not known. */
  folder: string;
  began: number;
  last: number;
  /** What it did with secrets, or tried to. */
  secrets: {
    outcome: "blocked" | "read" | "sent";
    /** The file or the credential's name; the site, when it was sent. */
    what: string;
    /** The files that what was sent came from. */
    from: string[];
    at: number;
  }[];
}

/** The feature key of a plan that includes Agent Audit (`Feature::SecurityWatch`, `crates/ls-entitlements`). */
const FEATURE = "security_watch";

/** What one recording has of one conversation, as `GET /v1/recordings` returns it. */
export interface Recording extends Part {
  name: string;
  agent: string;
  computer: string;
  /** The folder the agent was started in; empty when the recorder did not say. */
  folder: string;
  /** How many files it changed. */
  files: number;
  /** How many it read, but not those of the system and of installed packages. Only this computer says so. */
  files_read?: number;
  commands?: number | null;
  /** How many sites it reached. */
  sites: number;
  /** Whether its last line arrived; false while the agent still runs or the recorder was stopped. */
  ended: boolean;
  /** Whether the agent is still open. Only this computer knows it of its own. */
  open?: boolean | null;
}
export type Talk = Conversation<Recording>;

/** `before` is the last one of the answer before, and `opened` the one whose conversation is asked for. */
const recordingsList = async (
  before?: Recording,
  looking?: Record<string, string | undefined>,
  local = false,
  opened?: string,
) => {
  const plan = remembered().get(PLAN_NOW) as boolean | undefined;
  // What is known shows at once. Whoever shows the list also asks for the plan, and hears when it changed (`onPlan`).
  const free = !(plan ?? (await entitled()));
  // The page and the number beside its name hear the same news at the same moment.
  const key = JSON.stringify([before?.id, looking, free, local, opened]);
  const same = asked.get(key);
  if (same) return same;
  const list = JSON.stringify([before?.id, looking, free, opened]);
  const had = told.get(list);
  const answer = call<News>("plugin:recordings|recordings_list", {
    before: before && { id: before.id, name: before.name },
    looking,
    opened,
    free,
    local,
    had: had?.token,
  }).then(({ token, order, rows }) => {
    const now = new Map(order.map((k) => [k, rows[k] ?? had!.rows.get(k)!]));
    told.delete(list);
    told.set(list, { token, rows: now });
    if (told.size > MOST_TOLD) told.delete(told.keys().next().value!);
    return [...now.values()];
  });
  asked.set(key, answer);
  setTimeout(() => asked.delete(key));
  return answer;
};
/** An answer: every row's key, and the rows that are not as they were in the answer before (`mirror.rs`). */
interface News {
  token: string;
  order: string[];
  rows: Record<string, Recording>;
}
/** The last answer of each list, which the next one goes on from. */
const told = new Map<string, { token: string; rows: Map<string, Recording> }>();
const MOST_TOLD = 8;
/** What was asked for in this moment. */
const asked = new Map<string, Promise<Recording[]>>();
export const newestRecordings = (local = false) => recordingsList(undefined, undefined, local);
/** All runs of a conversation: the list may have only some of them. */
export async function allRuns(r: Talk): Promise<Recording[]> {
  if (!r.conversation) return r.runs;
  const [newest] = r.runs;
  const rows = await recordingsList(undefined, { conversation: r.conversation.body }, false, newest!.id);
  // One that was changed meanwhile is the server's now, under another id.
  const it = rows.find((p) => p.id === newest!.id) ?? rows.find((p) => p.name === newest!.name);
  return it ? runsOf(rows, partOf(it)) : r.runs;
}
/** One page of a recording's lines, as `GET /v1/recordings/{id}` returns it: the newest, or what came before one. */
export const recordingPage = (id: string, before?: number) =>
  call<Lines>("plugin:recordings|recording_page", { id, before });
/** The page that last tells of this secret. None when the recording is not on this computer. */
const pageAbout = ({ id, conversation }: Recording, secret: Named) =>
  call<Lines | null>("plugin:recordings|recording_about", { id, conversation: conversation?.body, secret });
/** What did this the last time, from the newest of these runs that tells of it. Undefined when none is here. `joined`: what
 * several sub-agents did in the same way is one. */
export async function lastTime(named: Named, runs: Recording[], joined = false): Promise<Trace[] | undefined> {
  for (const run of runs) {
    const page = await pageAbout(run, named);
    if (!page) continue;
    const { steps } = toldOf([withOlder(undefined, page)], [run]);
    const traces = tracesOf(joined ? steps.map((s) => ({ ...s, sub: undefined })) : steps, agentOf(run));
    const same = traces.filter(
      (t) => !missingIn({ ...NO_SECRETS, secret_others: run.secret_others && [], ...summaryOf(named) }, [t]).length,
    );
    if (same.length) return same;
  }
  return undefined;
}
const NO_SECRETS = { secret_sent_to: [], secret_reads: [], secret_tries: [], secret_blocks: [] };
/** A summary that names nothing else. */
function summaryOf({ kind, what, by }: Named): Partial<Summary> {
  if (by) {
    const of = { by, reads: [], tries: [], blocks: [] };
    const key = kind === "read" ? "reads" : kind === "denied" ? "tries" : "blocks";
    return { secret_others: [{ ...of, [key]: [what] }] };
  }
  const key = {
    sent: "secret_sent_to",
    maybe: "secret_maybe",
    read: "secret_reads",
    denied: "secret_tries",
    blocked: "secret_blocks",
  }[kind];
  return { [key]: [what] };
}

/** What agents did with a file in one conversation on this computer, for the page of its finding. `file` as the recorder
 * writes it, whole. Sub-agents are left out: their ids are new in every recording, and the same way is one case. */
export async function tracesAbout(conversation: string, named: Named[]): Promise<Trace[]> {
  const rows = await recordingsList(undefined, { conversation }, true);
  const runs = runsOf(
    rows,
    partOf(rows.find((r) => r.conversation?.body === conversation || r.id === conversation) ?? rows[0]!),
  );
  const all = await Promise.all(named.map((n) => lastTime(n, runs, true)));
  return [...new Map(all.flatMap((t) => t ?? []).map((t) => [t.id, t])).values()];
}
/** What was written after a page, or the newest page. */
export const newerPage = (id: string, after?: number) => call<Lines>("plugin:recordings|recording_page", { id, after });

/** What the server last said of the plan: recordings on this computer can be read without it. */
const PLAN = "locksmith.recordings.plan";
/** The same, of this user and workspace. */
export const PLAN_NOW = "plan";
const PLANNED = "locksmith-recordings-plan";
/** Reads again when the plan is another than the one that was known. */
export function usePlan(again: () => void) {
  useEffect(() => {
    window.addEventListener(PLANNED, again);
    return () => window.removeEventListener(PLANNED, again);
  }, [again]);
}

/** Whether the plan keeps recordings on the server. Without that they stay on this computer. */
export async function entitled(): Promise<boolean> {
  type Ent = components["schemas"]["EntitlementsResponse"];
  const memory = remembered();
  const now = (has: boolean) => {
    const had = memory.get(PLAN_NOW);
    memory.set(PLAN_NOW, has);
    if (had !== undefined && had !== has && memory === remembered()) window.dispatchEvent(new Event(PLANNED));
    return has;
  };
  try {
    const has = (unwrap(await api.GET("/v1/entitlements")) as Ent).features.includes(FEATURE);
    localStorage.setItem(PLAN, has ? "server" : "computer");
    return now(has);
  } catch (e) {
    const last = localStorage.getItem(PLAN);
    if (!last) throw e;
    return now(last === "server");
  }
}

export const Failed = ({ error }: { error: string }) => (
  <Alert variant="destructive" className="mb-4">
    <AlertDescription>{error}</AlertDescription>
  </Alert>
);
/** What the app calls some agents, and the recorder calls them. */
const ALSO: Record<string, string[]> = { "GitHub Copilot": ["Copilot"], "Devin Desktop": ["Devin", "Windsurf"] };

/** Where an older app kept the marks. */
const SEEN = "locksmith.recordings.seen";
export const SAW = "locksmith-recordings-seen";
const othersOf = (r: Talk) => (r.secret_others ?? []).reduce((n, o) => n + o.reads.length + o.tries.length, 0);
/** What a user must look at in a recording, or "" when that is nothing. What was blocked did no harm. More of it makes a
 * recording new again. */
export const wrong = (r: Talk) =>
  r.changed_at || r.secret_reads.length || r.secret_tries.length || othersOf(r)
    ? `${r.key} ${r.changed_at ? 1 : 0} ${r.secret_reads.length} ${r.secret_tries.length}${othersOf(r) ? ` ${othersOf(r)}` : ""}`
    : "";
/** Whatever is stored there, never an error. */
function seenIn(text: string): string[] {
  try {
    const all: unknown = JSON.parse(text);
    return Array.isArray(all) ? all.filter((x) => typeof x === "string") : [];
  } catch {
    return [];
  }
}
const look = (marks: string[]) => call<void>("plugin:recordings|recordings_look", { marks });
/** What the user has looked at, from the app's database. What an older app kept in the window goes there first. */
export async function seen(): Promise<string[]> {
  const old = localStorage.getItem(SEEN);
  if (old !== null) {
    await look(seenIn(old));
    localStorage.removeItem(SEEN);
  }
  return (await call<string[] | null>("plugin:recordings|recordings_looked")) ?? [];
}
/** When it cannot be saved, the recording only stays new. */
export const see = (mark: string) =>
  look([mark]).then(
    () => window.dispatchEvent(new Event(SAW)),
    () => {},
  );

/** What happened to secrets is the Secrets filter, so it is not among the actions too. */
/** What the list tells of secrets. What only may have happened stands in the recording. */
export const TELLS = Object.entries(SECRETS).flatMap(([kind, label]) => (kind === "maybe" ? [] : [label]));

/** What the user searches for and the filters they picked. */
export interface Query {
  words: string;
  picks: FilterValue;
}
/** The name the app has for an agent of the recorder. */
export const called = (agent: string) => Object.keys(ALSO).find((k) => ALSO[k]!.includes(agent)) ?? agent;

/** The same in the server's words, or nothing for every recording. */
export function askedIn({ words, picks }: Query): Record<string, string | undefined> | undefined {
  if (!words && Object.keys(picks).length === 0) return undefined;
  const did = didOf(picks.did);
  return {
    q: words || undefined,
    did: did.length > 0 ? did.join() : undefined,
    agent: picks.agent?.flatMap((a) => [a, ...(ALSO[a] ?? [])]).join("\n"),
    project: picks.project?.join("\n"),
    since: sinceOf(picks.when?.[0]),
    secrets: picks.secrets?.length ? "true" : undefined,
  };
}

/** Both, without what is in the first already. One that was changed on this computer is the server's since, under another
 * id: its row from before says nothing of that. */
const merged = (had: Recording[], more: Recording[]) => {
  const known = new Set(had.map(partOf));
  const file = (r: Recording) => partOf({ ...r, id: r.name });
  const changed = new Set(had.filter((r) => r.changed_at).map(file));
  return [...had, ...more.filter((r) => !known.has(partOf(r)) && !changed.has(file(r)))];
};

/** Recordings that were loaded after the first page of a list. */
interface Older {
  key: string;
  rows: Recording[];
  end: boolean;
}
const OLDER = "recordings older";

/** The newest recordings that match, and the older ones that were asked for since. */
export function useRecordings(query: Query) {
  const key = JSON.stringify(query);
  const {
    data: got,
    error,
    again,
  } = useRead(
    async (local) => ({ key, rows: await recordingsList(undefined, askedIn(query), local) }),
    NEWS,
    // Whoever comes back from a recording finds the list as it was, of a search too.
    askedIn(query) ? "recordings found" : "recordings",
  );
  usePlan(again);
  const had = useRef(got);
  const [older, setOlder] = useState(() => remembered().get(OLDER) as Older | undefined);
  useEffect(() => void (older && remembered().set(OLDER, older)), [older]);
  const [loading, setLoading] = useState(false);
  const [failed, setFailed] = useState("");
  // What arrived under any search: the choices stay while one of them is picked.
  const [known, setKnown] = useState<Recording[]>([]);
  const first = useRef(key);
  useEffect(() => {
    if (first.current === key) return;
    first.current = key;
    setFailed("");
    again();
  }, [key, again]);
  useEffect(() => {
    if (!got) return;
    setKnown((had) => merged(had, got.rows));
    // One that a new recording pushes off the first page stays, now that more is shown.
    setOlder((had) => (had?.key === got.key ? { ...had, rows: merged(got.rows, had.rows) } : had));
  }, [got]);
  // Opened with a filter, it still needs the others to choose from.
  const narrow = useRef(!!askedIn(query));
  useEffect(() => {
    if (narrow.current)
      newestRecordings().then(
        (rows) => setKnown((had) => merged(had, rows)),
        () => {}, // The list says what is wrong.
      );
  }, []);
  // The newest are read again with every change, and new ones push others down.
  const mine = older?.key === got?.key ? older : undefined;
  const data = useMemo(() => got && merged(got.rows, mine?.rows ?? []), [got, mine]);
  const now = useRef(key);
  now.current = key;
  const loadMore = async () => {
    setLoading(true);
    setFailed("");
    try {
      const rows = await recordingsList(data!.at(-1)!, askedIn(query));
      setOlder((had) => ({ key, rows: merged(had?.key === key ? had.rows : data!, rows), end: rows.length < LISTED }));
      setKnown((had) => merged(had, rows));
    } catch (e) {
      if (now.current === key) setFailed(messageOf(e));
    }
    setLoading(false);
  };
  return {
    data,
    known,
    error,
    again,
    /** What it answers. */
    answers: got?.key,
    /** Whether what is shown answers what is asked now. */
    fresh: got?.key === key,
    /** Whether it was read on this visit, not only remembered from the last one. */
    current: got !== had.current,
    // A full answer can have more behind it.
    more: !!got && !mine?.end && (!!mine || got.rows.length >= LISTED),
    loading,
    failed,
    loadMore,
  };
}
export const ALL: Query = { words: "", picks: {} };

/** The recording that is opened from the list, and what was looked for: its page starts with it. */
export interface Handed {
  recording: Talk;
  looking?: Looking;
}
export const HANDED = "recordings handed";

/** Whether a link names this one: by its key, one of its runs, or the agent's id of the conversation. */
export const isOf = (r: Talk, item: string) =>
  r.key === item || r.runs.some((p) => p.id === item || p.conversation?.body === item);
/** Whether both are the same file of the recorder. One that was changed on this computer has another id since. */
export const sameFile = (a: Talk, b: Talk) =>
  a.runs.some((p) => b.runs.some((q) => p.name === q.name && p.conversation?.body === q.conversation?.body));

/** Whether nothing of it changed. The list keeps the rows that did not. */
export const sameRuns = (a: Talk, b: Talk) =>
  a.runs.length === b.runs.length && a.runs.every((r, i) => r === b.runs[i]);
