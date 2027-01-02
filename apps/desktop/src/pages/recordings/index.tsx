// Agent Audit: the recordings of what agents did on this computer, whatever the user's role. On Team and Enterprise the
// server keeps them, and those of other users and computers are in the console. On Free they never leave this computer.
// The window may not ask the API for the recordings paths, so the `recordings` Rust part asks for it with the user's
// sign-in and hands the JSON here (`src-tauri/src/recordings`).
// Secret values never arrive: the recorder removes them before a line is written, and this page shows only what it kept.
import { useCallback, useEffect, useMemo, useRef, useState, type RefObject } from "react";
import { unwrap, type components } from "@locksmith/sdk";
import { Alert, AlertDescription } from "@locksmith-hq/ui/alert";
import {
  Breadcrumb,
  BreadcrumbItem,
  BreadcrumbLink,
  BreadcrumbList,
  BreadcrumbPage,
  BreadcrumbSeparator,
} from "@locksmith-hq/ui/breadcrumb";
import { Button } from "@locksmith-hq/ui/button";
import { EmptyState } from "@locksmith-hq/ui/empty-state";
import { FilterBar, type FilterValue } from "@locksmith-hq/ui/filter-bar";
import { InputGroup, InputGroupAddon, InputGroupInput } from "@locksmith-hq/ui/input-group";
import { Loader } from "@locksmith-hq/ui/loader";
import { TimeStamp } from "@locksmith-hq/ui/time-stamp";
import { Timeline } from "@locksmith-hq/ui/timeline";
import { Tooltip, TooltipContent, TooltipProvider, TooltipTrigger } from "@locksmith-hq/ui/tooltip";
import {
  FilePen,
  FileText,
  KeyRound,
  Radio,
  Search,
  ArrowDownWideNarrow,
  ArrowUp,
  Terminal,
  Waypoints,
} from "lucide-react";
import { motion } from "motion/react";
import { api, call, messageOf, remembered } from "../../lib/bridge";
import { useRead, type Topic } from "../../lib/read";
import { Cut } from "./cut";
import { useHold } from "./hold";
import { useFlash, useOrder } from "./live";
import { Appears } from "./moving";
import { beside, home, momentsOf, plural } from "./recordings-moments";
import {
  conversationsOf,
  isMore,
  partOf,
  readNew,
  ready,
  readOn,
  runsOf,
  toldOf,
  type Conversation,
  type Part,
  type Read,
} from "./recordings-conversations";
import { placesOf, withOlder, type Lines } from "./recordings-model";
import {
  ACTIONS as DONE,
  WHEN,
  didOf,
  lookingIn,
  matching,
  projectOf,
  readsFrom,
  sinceOf,
  type Looking,
} from "./recordings-search";
import { Sites } from "./recordings-sites";
import {
  AgentIcon,
  FIRST_PAGE,
  OlderRecordings,
  RecordingsTable,
  agentOf,
  calledOf,
  useNow,
  type At,
} from "./recordings-table";
import { Overloaded } from "./late";
import { filesChanged, filesRead, folderOf, type Step } from "./recordings-steps";
import { SECRETS, STATUS, isAmong, isIdle, isIn, stateOf, type State } from "./recordings-state";
import { Conversation as Talked } from "./conversation";
import { exchangesOf } from "./exchanges";
import type { FactKind } from "./facts";
import { Fact, MomentItem } from "./moment-item";
import { Panel, type Scope } from "./panel";
import { useRows } from "./recording-findings";
import { bare, missingIn, tracesOf, type Named, type Summary, type Trace } from "./traces";
import { readAfterQuit, usePauses } from "./after-quit";
import { ThisComputer, TopBanner, useHere } from "./this-computer";
import { Times } from "./times";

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
interface Recording extends Part {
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
type Talk = Conversation<Recording>;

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
const newestRecordings = (local = false) => recordingsList(undefined, undefined, local);
/** All runs of a conversation: the list may have only some of them. */
async function allRuns(r: Talk): Promise<Recording[]> {
  if (!r.conversation) return r.runs;
  const [newest] = r.runs;
  const rows = await recordingsList(undefined, { conversation: r.conversation.body }, false, newest!.id);
  // One that was changed meanwhile is the server's now, under another id.
  const it = rows.find((p) => p.id === newest!.id) ?? rows.find((p) => p.name === newest!.name);
  return it ? runsOf(rows, partOf(it)) : r.runs;
}
/** One page of a recording's lines, as `GET /v1/recordings/{id}` returns it: the newest, or what came before one. */
const recordingPage = (id: string, before?: number) => call<Lines>("plugin:recordings|recording_page", { id, before });
/** The page that last tells of this secret. None when the recording is not on this computer. */
const pageAbout = ({ id, conversation }: Recording, secret: Named) =>
  call<Lines | null>("plugin:recordings|recording_about", { id, conversation: conversation?.body, secret });
/** What did this the last time, from the newest of these runs that tells of it. Undefined when none is here. */
async function lastTime(named: Named, runs: Recording[]): Promise<Trace[] | undefined> {
  for (const run of runs) {
    const page = await pageAbout(run, named);
    if (!page) continue;
    const { steps } = toldOf([withOlder(undefined, page)], [run]);
    const traces = tracesOf(steps, agentOf(run));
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
 * writes it, whole. */
export async function tracesAbout(conversation: string, named: Named[]): Promise<Trace[]> {
  const rows = await recordingsList(undefined, { conversation }, true);
  const runs = runsOf(
    rows,
    partOf(rows.find((r) => r.conversation?.body === conversation || r.id === conversation) ?? rows[0]!),
  );
  const all = await Promise.all(named.map((n) => lastTime(n, runs)));
  return [...new Map(all.flatMap((t) => t ?? []).map((t) => [t.id, t])).values()];
}
/** What was written after a page, or the newest page. */
const newerPage = (id: string, after?: number) => call<Lines>("plugin:recordings|recording_page", { id, after });

/** What the server last said of the plan: recordings on this computer can be read without it. */
const PLAN = "locksmith.recordings.plan";
/** The same, of this user and workspace. */
const PLAN_NOW = "plan";
const PLANNED = "locksmith-recordings-plan";
/** Reads again when the plan is another than the one that was known. */
function usePlan(again: () => void) {
  useEffect(() => {
    window.addEventListener(PLANNED, again);
    return () => window.removeEventListener(PLANNED, again);
  }, [again]);
}

/** Whether the plan keeps recordings on the server. Without that they stay on this computer. */
async function entitled(): Promise<boolean> {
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

/** What the list of recordings changes with: more was written on this computer. */
const NEWS: Topic[] = ["recordings"];

const Failed = ({ error }: { error: string }) => (
  <Alert variant="destructive" className="mb-4">
    <AlertDescription>{error}</AlertDescription>
  </Alert>
);

/** Moments drawn before a button: an agent can do thousands of things. */
const MOMENTS = 100;
/** The server lists this many recordings at a time. */
const LISTED = 200;

interface Opened {
  runs: Recording[];
  read: Read;
  /** Whether older actions were asked for: they stay then, however long it gets. */
  asked?: boolean;
  /** Only its newest page, before it is known which older runs there are. It is not kept for the next visit. */
  partial?: boolean;
}
/** Recordings that show at once when they are opened again. Each can be many megabytes. */
const OPENED = 4;
function openedBefore(): Map<string, Opened> {
  const memory = remembered();
  const all = (memory.get("opened") as Map<string, Opened> | undefined) ?? new Map<string, Opened>();
  memory.set("opened", all);
  return all;
}
/** More lines than this since then are read faster from the end back, as for one that was never opened. */
const MISSED = 5000;
function stillGood(had: Opened | undefined, listed: Talk, long = false): Opened | undefined {
  const lines = (runs: Recording[]) => new Map(runs.map((r) => [partOf(r), r.lines]));
  const were = lines(had?.runs ?? []);
  const missed = !long && listed.runs.some((r) => r.lines - (were.get(partOf(r)) ?? r.lines) > MISSED);
  // It was read on this computer, and is the server's now, or the other way around: it was changed here, or is gone here.
  const ids = new Map(had?.runs.map((r) => [r.name, r.id]));
  const elsewhere = listed.runs.some((r) => (ids.get(r.name) ?? r.id) !== r.id);
  return missed || elsewhere ? undefined : had;
}

/** `looking` is what is searched for in it: only that is shown, until the user asks for everything. */
function Detail({
  recording: listed,
  looking,
  behind,
  go,
}: {
  recording: Talk;
  looking?: Looking;
  /** Set when its news could not be read, so that the next news of any recording has it tried again. */
  behind: RefObject<boolean>;
  go: (page: string) => void;
}) {
  const page = useRef<HTMLDivElement>(null);
  useHold(page, "li");
  const [memory] = useState(() => openedBefore());
  const [got, setGot] = useState(() => stillGood(memory.get(listed.key), listed));
  /** The same, for what goes on while it is drawn. */
  const latest = useRef(got);
  const [loading, setLoading] = useState(false);
  const [failed, setFailed] = useState("");
  const [most, setMost] = useState(MOMENTS);
  /** Whether this recording is still the one on the page. */
  const here = useRef(true);
  /** What the list says of it now; another conversation is another `Detail`. */
  const now = useRef(listed);
  now.current = listed;
  const show = useCallback(
    (next: NonNullable<typeof got>) => {
      latest.current = next;
      setGot(next);
      if (next.partial) return;
      const { key } = now.current;
      memory.delete(key);
      memory.set(key, next);
      if (memory.size > OPENED) memory.delete(memory.keys().next().value!);
    },
    [memory],
  );
  /** Shows it once it is told, which is done a part at a time: a long recording must not hold up the window. */
  const tellFirst = useCallback(
    async (next: Opened, on: () => boolean) => {
      if (!on()) return;
      await ready(next.read, next.runs);
      if (on()) show(next);
    },
    [show],
  );
  /** Older actions and new ones are read one after the other, so that neither forgets the other's. */
  const turn = useRef(Promise.resolve());
  /** Whether that goes on, for those who ask before the page is drawn again. */
  const busy = useRef(false);
  const load = useCallback(
    (on: () => boolean = () => here.current, anew = false) => {
      busy.current = true;
      setLoading(true);
      setFailed("");
      turn.current = turn.current.then(async () => {
        if (!on()) return;
        try {
          const had = anew || latest.current?.partial ? undefined : latest.current;
          const asked = !!had || (!anew && latest.current?.asked);
          let runs = had?.runs;
          let first: Promise<Lines> | undefined;
          const newest = now.current.runs[0]!;
          if (!runs) {
            // Its newest page shows at once: it does not wait for the list of its runs.
            const mine = now.current.runs;
            const all = allRuns(now.current);
            all.catch(() => {}); // Whoever waits for either hears of it.
            first = recordingPage(newest.id);
            // One that cannot be read may have another id since, which that list knows.
            const early = await first.catch(() => undefined);
            if (!on()) return;
            if (early) await tellFirst({ runs: mine, read: [withOlder(undefined, early)], asked, partial: true }, on);
            runs = await all;
            if (!on()) return;
          }
          const of = runs;
          const page = (id: string, before?: number) => {
            const early = id === newest.id && before === undefined ? first : undefined;
            first = undefined;
            return early ?? recordingPage(id, before);
          };
          await readOn(had?.read ?? [], of, page, async (read) => {
            await tellFirst({ runs: of, read, asked }, on);
            return on();
          });
        } catch (e) {
          // What came before an error is shown, and the button goes on from there.
          if (on()) setFailed(messageOf(e));
          behind.current = true;
        }
        if (!on()) return;
        busy.current = false;
        setLoading(false);
      });
    },
    [tellFirst, behind],
  );
  useEffect(() => {
    let on = true;
    here.current = true;
    if (!latest.current) load(() => on);
    return () => {
      on = false;
      here.current = false;
    };
  }, [load]);
  // The agent goes on, and so does what is open.
  useEffect(() => {
    turn.current = turn.current.then(async () => {
      if (!latest.current || !here.current) return;
      // The user was elsewhere for long: what is shown stays until its newest page is there.
      // Not when older actions were asked for: a busy agent would send that back to the end again and again.
      if (!stillGood(latest.current, listed, latest.current.asked)) return load(undefined, true);
      const next = await readNew(latest.current, listed.runs, newerPage).catch(() => {
        behind.current = true;
      });
      if (!next) return;
      await ready(next.read, next.runs);
      if (here.current) show({ ...latest.current, ...next });
    });
  }, [listed, show, load, behind]);
  const recording = useMemo(() => conversationsOf(got?.runs ?? listed.runs)[0]!, [got, listed]);
  const { story, steps } = useMemo(() => toldOf(got?.read ?? [], got?.runs ?? []), [got]);
  const older = !!got && (got.partial || isMore(got.read, got.runs));
  const key = looking && JSON.stringify(looking);
  /** The search for which everything was asked for. Another one shows only what matches again. */
  const [every, setEvery] = useState<string>();
  const only = !!key && every !== key;
  const moments = useMemo(() => {
    if (!only) return momentsOf(steps).reverse();
    const hits = new Set(matching(steps, JSON.parse(key) as Looking));
    // Two that match, with something else between them, stay two.
    const runs: Step[][] = [[]];
    for (const step of steps) {
      if (hits.has(step)) runs.at(-1)!.push(step);
      else if (runs.at(-1)!.length > 0) runs.push([]);
    }
    return runs.flatMap(momentsOf).reverse();
  }, [steps, only, key]);
  const none = moments.length === 0;
  // The server found it, so it is further back when it is not here yet.
  useEffect(() => {
    if (only && none && older && !loading && !failed) load();
  }, [only, none, older, got, loading, failed, load]);
  const agent = agentOf(recording);
  const traces = useMemo(() => tracesOf(steps, agent), [steps, agent]);
  /** What only the summary tells of, which is all of the recording. */
  const missing = useMemo(() => missingIn(recording, traces), [recording, traces]);
  const rows = useRows(
    useMemo(() => [...traces, ...missing.map((m) => bare(m, agent))], [traces, missing, agent]),
    home,
  );
  const exchanges = useMemo(() => exchangesOf(story.talk, steps).reverse(), [story, steps]);
  const [opened, setOpened] = useState<{ id?: string; scope: Scope; filter?: FactKind }>();
  // The list knows of all of them, and not only of those in what is loaded.
  const places = useMemo(() => {
    const names = (older && recording.site_names) || placesOf(story);
    return { names, total: older ? Math.max(recording.sites, names.length) : names.length };
  }, [older, recording, story]);
  const folder = useMemo(() => folderOf(steps), [steps]);
  const files = useMemo(
    () => (older ? recording.files : filesChanged(steps, folder, story.sources.length > 0)),
    [older, recording, steps, folder, story],
  );

  // This computer counts them over the whole recording. A server does not, so there they are known once all is loaded.
  const reads = useMemo(
    () => recording.files_read ?? (older ? undefined : filesRead(steps)),
    [older, recording, steps],
  );
  const find = useCallback((named: Named) => lastTime(named, latest.current!.runs), []);
  const openOne = useCallback((id: string, filter?: FactKind) => setOpened({ id, scope: "response", filter }), []);
  const short = useCallback((text: string) => home(folder ? text.replaceAll(folder, "") : text), [folder]);
  const all: unknown[] = only ? moments : exchanges;

  if (!got) return failed ? <Failed error={failed} /> : <Loader />;
  const more = () => {
    latest.current!.asked = true;
    setMost(most + MOMENTS);
    if (all.length <= most + MOMENTS && older) load();
  };
  const everything = (
    <Button type="button" variant="link" size="sm" className="h-auto p-0" onClick={() => setEvery(key)}>
      Show everything
    </Button>
  );
  const found = new Set(rows.map((r) => r.id)).size;
  const gone = recording.secret_sent_to.length > 0 || (recording.secret_maybe ?? []).length > 0;
  const ran = recording.commands ?? (older ? 0 : steps.filter((s) => s.kind === "run" && !beside(s)).length);
  // Of the whole recording, or nothing: a number that grows as more is loaded says something wrong.
  const says = {
    ran: ran > 0 && plural(ran, "command"),
    reads: reads !== undefined && `${plural(reads, "file")} read`,
    files: `${plural(files, "file")} changed`,
    sites: `${plural(places.total, "site")} reached`,
  };
  return (
    <div ref={page}>
      <Appears>
        {recording.changed_at && (
          <Alert variant="destructive" className="mb-4">
            <AlertDescription>
              This recording was changed on the computer after it was written. The server keeps the lines that arrived
              before then.
            </AlertDescription>
          </Alert>
        )}
        {recording.cut_at && (
          <Alert className="mb-4">
            <AlertDescription>
              The recorder was stopped while the agent worked. What it did after that is not here.
            </AlertDescription>
          </Alert>
        )}
        {moments.length > 0 && (
          <div
            className="mb-7 flex cursor-pointer flex-wrap items-center gap-x-5 gap-y-1 rounded-lg border border-border bg-card px-4 py-2.5 text-sm text-muted-foreground hover:outline-2 hover:outline-(--brand-border) has-[button:focus-visible]:outline-2"
            aria-label="Summary"
            role="group"
            onClick={() => setOpened({ id: opened?.id, scope: "session" })}
          >
            <Button
              type="button"
              variant="ghost"
              aria-haspopup="dialog"
              className={`h-auto gap-1.5 p-0! font-semibold hover:bg-transparent ${found ? (gone ? "text-(--destructive-text) hover:text-(--destructive-text)" : "text-(--warning-text) hover:text-(--warning-text)") : ""}`}
            >
              {found ? (
                <KeyRound className="size-3.5" aria-hidden="true" />
              ) : (
                <Waypoints className="size-3.5" aria-hidden="true" />
              )}
              {found ? plural(found, "recording finding") : "Session activity"}
            </Button>
            {ran > 0 && <Fact icon={Terminal}>{says.ran}</Fact>}
            {reads !== undefined && <Fact icon={FileText}>{says.reads}</Fact>}
            <Fact icon={FilePen}>{says.files}</Fact>
            {/* Its tooltip stays when it is pressed. */}
            <span onClick={(e) => e.stopPropagation()}>
              <Sites {...places} />
            </span>
          </div>
        )}
        {only ? (
          <>
            <div className="mb-3 flex items-center gap-1.5 text-sm text-muted-foreground">
              <h2 className="m-0 mr-1.5 text-sm font-semibold text-foreground">Search results</h2>
              Only what matches {everything}
            </div>
            {!none ? (
              <Timeline key={key} newestFirst aria-label="What the agent did">
                {moments.slice(0, most).map((m) => (
                  <MomentItem key={m.id} m={m} short={short} />
                ))}
              </Timeline>
            ) : (
              <p className="m-0 text-sm" role="status">
                {loading ? "Looking through older actions…" : "Nothing in the timeline matches."}
              </p>
            )}
          </>
        ) : exchanges.length ? (
          <Talked
            exchanges={exchanges.slice(0, most)}
            agent={agent}
            working={stateOf(recording) === "recording"}
            selected={opened?.scope === "response" ? opened.id : undefined}
            filter={opened?.filter}
            onOpen={openOne}
          />
        ) : (
          <EmptyState size="compact" title="Nothing to show">
            {older
              ? "The newest part of this recording holds no actions the agent took."
              : "This recording holds no actions the agent took."}
          </EmptyState>
        )}
        {failed && <Failed error={failed} />}
        {(all.length > most || older) && <OlderActions loading={loading} left={older} onClick={more} />}
      </Appears>
      <Panel
        open={!!opened}
        onClose={() => setOpened(undefined)}
        scope={opened?.scope ?? "session"}
        onScope={(scope) => setOpened({ id: opened?.id, scope })}
        exchange={exchanges.find((x) => x.id === opened?.id)}
        steps={steps}
        totals={Object.values(says).filter((x) => x !== false)}
        agent={agent}
        working={stateOf(recording) === "recording"}
        filter={opened?.filter}
        onFilter={(filter) => opened && setOpened({ ...opened, filter })}
        missing={missing}
        find={find}
        short={short}
        go={go}
        older={older ? <OlderActions loading={loading} left onClick={more} /> : undefined}
      />
    </div>
  );
}

/** `left`: whether older actions are still on the server, not only hidden. */
const OlderActions = ({ loading, left, onClick }: { loading: boolean; left: boolean; onClick: () => void }) => (
  <div className="mt-5 flex flex-wrap items-center gap-3 text-sm text-muted-foreground">
    <Button type="button" variant="outline" disabled={loading} onClick={onClick}>
      {loading ? "Loading…" : "Load more"}
    </Button>
    {left && !loading && "Older actions are not loaded yet."}
  </div>
);

/** Whether the plan keeps recordings on the server, for Settings. Undefined until that is known. */
export const usePlanKeeps = () => useRead(entitled, [], PLAN_NOW).data;

/** The agent whose recordings were asked for on another page, until this page opens. */
let wanted = "";
/** What the app calls some agents, and the recorder calls them. */
const ALSO: Record<string, string[]> = { "GitHub Copilot": ["Copilot"], "Devin Desktop": ["Devin", "Windsurf"] };

/** Beside each agent of this computer: an icon that leads to its recordings. `since` is there while it runs. */
export function OfAgent({ agent, go }: { agent: { name: string; since?: number | null }; go: (page: string) => void }) {
  // Without the recorder nothing is recorded, whatever runs.
  const here = useHere();
  const runs = typeof agent.since === "number" && here.data?.state === "on";
  return (
    <TooltipProvider>
      <Tooltip>
        <TooltipTrigger asChild>
          <Button
            type="button"
            variant="ghost"
            size="icon-sm"
            aria-label={`Recordings of ${agent.name}`}
            onClick={() => {
              wanted = agent.name;
              go("recordings");
            }}
          >
            <Radio className={runs ? "text-primary" : "text-muted-foreground"} />
          </Button>
        </TooltipTrigger>
        <TooltipContent>{runs ? "Recording" : "Recordings"}</TooltipContent>
      </Tooltip>
    </TooltipProvider>
  );
}

/** Where an older app kept the marks. */
const SEEN = "locksmith.recordings.seen";
const SAW = "locksmith-recordings-seen";
const othersOf = (r: Talk) => (r.secret_others ?? []).reduce((n, o) => n + o.reads.length + o.tries.length, 0);
/** What a user must look at in a recording, or "" when that is nothing. What was blocked did no harm. More of it makes a
 * recording new again. */
const wrong = (r: Talk) =>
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
async function seen(): Promise<string[]> {
  const old = localStorage.getItem(SEEN);
  if (old !== null) {
    await look(seenIn(old));
    localStorage.removeItem(SEEN);
  }
  return (await call<string[] | null>("plugin:recordings|recordings_looked")) ?? [];
}
/** When it cannot be saved, the recording only stays new. */
const see = (mark: string) =>
  look([mark]).then(
    () => window.dispatchEvent(new Event(SAW)),
    () => {},
  );

/** What happened to secrets is the Secrets filter, so it is not among the actions too. */
/** What the list tells of secrets. What only may have happened stands in the recording. */
const TELLS = Object.entries(SECRETS).flatMap(([kind, label]) => (kind === "maybe" ? [] : [label]));
const DID = Object.entries(DONE).flatMap(([did, label]) => (did === "secret" || did === "sent" ? [] : [label]));

/** What the user searches for and the filters they picked. */
interface Query {
  words: string;
  picks: FilterValue;
}
/** The name the app has for an agent of the recorder. */
export const called = (agent: string) => Object.keys(ALSO).find((k) => ALSO[k]!.includes(agent)) ?? agent;

/** The same in the server's words, or nothing for every recording. */
function askedIn({ words, picks }: Query): Record<string, string | undefined> | undefined {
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
function useRecordings(query: Query) {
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

/** While the user types, nothing is asked. */
const TYPING = 300;

/** The list as the user left it, for when they come back from a recording. */
interface Left {
  query: Query;
  at: At;
  /** Whether agents that were only opened are listed too. */
  idle: boolean;
}
const LEFT = "recordings left";
const ALL: Query = { words: "", picks: {} };
const left = (): Left =>
  wanted
    ? { query: { words: "", picks: { agent: [wanted] } }, at: FIRST_PAGE, idle: false }
    : ((remembered().get(LEFT) as Left | undefined) ?? { query: ALL, at: FIRST_PAGE, idle: false });

/** The recording that is opened from the list, and what was looked for: its page starts with it. */
interface Handed {
  recording: Talk;
  looking?: Looking;
}
const HANDED = "recordings handed";

const NONE: Talk[] = [];
const STATUSES = ["recording", "idle", "complete", "cut", "stopped", "changed"].map((s) => STATUS[s as State].label);

const FADED = { opacity: 0 };
const SHOWN = { opacity: 1, transition: { duration: 0.18 } };

/** The list. A recording opens on a page of its own (`Item`). */
export function Page({ go }: { go: (page: string) => void }) {
  const [start] = useState(left);
  const [query, setQuery] = useState(start.query);
  const [typed, setTyped] = useState(start.query.words);
  const [at, setAt] = useState(start.at);
  const [idle, setIdle] = useState(start.idle);
  const { words, picks } = query;
  useEffect(() => {
    wanted = "";
  }, []);
  useEffect(() => void remembered().set(LEFT, { query, at, idle } satisfies Left), [query, at, idle]);
  const ask = (next: Partial<Query>) => {
    setQuery((had) => ({ ...had, ...next }));
    setAt((had) => ({ ...had, page: 1 }));
  };
  useEffect(() => {
    if (typed.trim() === words) return;
    const timer = setTimeout(() => ask({ words: typed.trim() }), TYPING);
    return () => clearTimeout(timer);
  }, [typed, words]);
  const plan = useRead(entitled, [], PLAN_NOW);
  const here = useHere();
  const pauses = usePauses(here.data?.state);
  // A status changes with every moment, so it is picked here: the server is not asked for it.
  const sent = useMemo(() => {
    const { status: _, ...rest } = picks;
    return { words, picks: rest };
  }, [words, picks]);
  const {
    data: all,
    answers,
    current,
    known,
    error,
    again,
    fresh,
    more,
    loading,
    failed,
    loadMore,
  } = useRecordings(sent);
  const now = useNow(!!picks.status?.length);
  // The server tells which have to do with secrets, not what became of them.
  const found = useMemo(
    () =>
      all &&
      conversationsOf(all).filter(
        (r) =>
          (!picks.secrets?.length || isAmong(r, picks.secrets)) &&
          (!picks.status?.length || isIn(r, picks.status, now / 1000)),
      ),
    [all, picks.secrets, picks.status, now],
  );
  // An agent that was only opened has nothing to tell. A search still finds it.
  const idles = useMemo(() => (askedIn(query) ? [] : (found ?? []).filter(isIdle)), [found, query]);
  const data = useMemo(
    () => (idle || idles.length === found?.length ? found : found?.filter((r) => !idles.includes(r))),
    [found, idle, idles],
  );
  const page = useRef<HTMLDivElement>(null);
  const { down, up } = useHold(page, "tbody > tr");
  const [pointing, setPointing] = useState(false);
  // What was remembered from the last visit is old: the first answer on this one orders it.
  const list = JSON.stringify([answers, picks.status, picks.secrets, idle, current]);
  const { rows, waiting, stale, sort } = useOrder(data ?? NONE, list, down || pointing || at.page > 1);
  useFlash(page, rows, list);
  const toTop = () => {
    up();
    setPointing(false);
    setAt((had) => ({ ...had, page: 1 }));
  };
  // The list after a wait fades in. One that was remembered is there.
  const waited = useRef(!data);
  const searching = !!askedIn(query);
  const free = plan.data === false;
  if (!data) return error ? <Failed error={error} /> : <Loader />;

  const options = (of: (r: Recording) => string, picked: string[] = []) =>
    [...new Set([...known.map(of), ...picked])].filter(Boolean).sort((a, b) => a.localeCompare(b));
  const agents = Object.keys(picks).join() === "agent" && !words ? picks.agent!.join(" or ") : "";
  const none = !searching ? (
    <EmptyState title="No recordings yet">
      {!free && here.data?.state === "on" && !here.data.id && here.data.sends !== false
        ? "This computer was set up from another workspace or by an administrator, so its recordings are not here."
        : "What agents do on this computer shows here once it is recorded."}
    </EmptyState>
  ) : agents ? (
    <EmptyState title={`No recordings of ${agents} yet`}>They show here from the next time it works.</EmptyState>
  ) : (
    <EmptyState kind="no-results" size="compact" title="No recording matches">
      Remove a filter, or search for something else.
    </EmptyState>
  );
  return (
    <motion.div ref={page} initial={waited.current && FADED} animate={SHOWN}>
      {error && <Failed error={error} />}
      {here.data?.state === "on" && <Overloaded />}
      <ThisComputer here={here} free={free} onChange={again} />
      {(known.length > 0 || searching) && (
        <div className="mb-5 flex flex-wrap items-center gap-2">
          <FilterBar
            defaultValue={picks}
            onChange={(next) => ask({ picks: next })}
            filters={[
              { key: "did", label: "Action", options: DID },
              { key: "status", label: "Status", options: STATUSES },
              { key: "secrets", label: "Secrets", options: TELLS, single: true },
              { key: "agent", label: "Agent", options: options((r) => called(r.agent), picks.agent) },
              { key: "project", label: "Project", options: options(projectOf, picks.project) },
              { key: "when", label: "When", options: WHEN, single: true },
            ]}
          >
            <InputGroup className="w-80 max-w-full">
              <InputGroupAddon>
                <Search />
              </InputGroupAddon>
              <InputGroupInput
                type="search"
                aria-label="Search recordings"
                placeholder="Name, site, file or command"
                maxLength={200}
                value={typed}
                onChange={(e) => setTyped(e.target.value)}
              />
            </InputGroup>
          </FilterBar>
          {stale && (
            <Button
              type="button"
              variant="ghost"
              size="sm"
              className="ml-auto"
              onClick={() => {
                toTop();
                sort();
              }}
            >
              <ArrowDownWideNarrow />
              Sort by latest
            </Button>
          )}
        </div>
      )}
      {searching && data.length > 0 && (
        <p className="m-0 mb-4 text-sm text-muted-foreground" role="status">
          {!fresh
            ? "Searching…"
            : more
              ? `The newest ${data.length} recordings that match`
              : `${plural(data.length, "recording")} ${data.length === 1 ? "matches" : "match"}`}
        </p>
      )}
      {data.length === 0 ? (
        none
      ) : (
        <div onPointerMove={(e) => setPointing(e.pointerType === "mouse")} onPointerLeave={() => setPointing(false)}>
          <div className="pointer-events-none sticky top-12 z-10 flex h-0 justify-center">
            {waiting > 0 && (
              <Appears className="pointer-events-auto -mt-9 h-fit">
                <Button type="button" size="sm" className="shadow-md" onClick={toTop}>
                  <ArrowUp />
                  {waiting} new
                </Button>
              </Appears>
            )}
          </div>
          <RecordingsTable
            rows={rows}
            ordered
            // Among what a search found they would say nothing.
            pauses={searching ? undefined : pauses}
            at={at}
            onAt={setAt}
            when={(ms) => <TimeStamp at={ms} />}
            open={(r) => {
              const looking = lookingIn(r, { did: didOf(picks.did), words });
              remembered().set(HANDED, { recording: r, looking } satisfies Handed);
              go(`recordings/${r.key}`);
            }}
          />
        </div>
      )}
      {failed && (
        <div className="mt-4">
          <Failed error={failed} />
        </div>
      )}
      {more && (
        <OlderRecordings
          text={
            searching
              ? `The newest ${data.length} that match are loaded.`
              : `The newest ${data.length} recordings are loaded.`
          }
          busy={loading || !fresh}
          onClick={() => void loadMore()}
        />
      )}
      {idles.length > 0 && data !== found && (
        <Button
          type="button"
          variant="link"
          size="sm"
          className="mt-3 h-auto p-0 text-[13px] whitespace-normal"
          onClick={() => setIdle(true)}
        >
          Show {idles.length} in which nothing was done
        </Button>
      )}
    </motion.div>
  );
}

/** Whether a link names this one: by its key, one of its runs, or the agent's id of the conversation. */
const isOf = (r: Talk, item: string) =>
  r.key === item || r.runs.some((p) => p.id === item || p.conversation?.body === item);
/** Whether both are the same file of the recorder. One that was changed on this computer has another id since. */
const sameFile = (a: Talk, b: Talk) =>
  a.runs.some((p) => b.runs.some((q) => p.name === q.name && p.conversation?.body === q.conversation?.body));

/** Whether nothing of it changed. The list keeps the rows that did not. */
const sameRuns = (a: Talk, b: Talk) => a.runs.length === b.runs.length && a.runs.every((r, i) => r === b.runs[i]);

/** The page of one recording. Other pages link to it as `recordings/<id>`. */
export function Item({ item, go }: { item: string; go: (page: string) => void }) {
  const [handed] = useState(() => {
    const it = remembered().get(HANDED) as Handed | undefined;
    remembered().delete(HANDED);
    return it && isOf(it.recording, item) ? it : undefined;
  });
  const { data, error, fresh, current, more, loading, failed, loadMore } = useRecordings(ALL);
  const last = useRef(handed?.recording);
  const behind = useRef(false);
  const open = useMemo(() => {
    const all = conversationsOf(data ?? []);
    const had = last.current;
    const now = all.find((r) => isOf(r, item)) ?? (had && (all.find((r) => sameFile(r, had)) ?? had));
    // News of another recording draws nothing here again.
    return had && !behind.current && now?.key === had.key && sameRuns(now, had) ? had : now;
  }, [data, item]);
  if (last.current !== open) behind.current = false;
  last.current = open;
  // It may be on an older page of the list, so those are read until it is there.
  const look = !open && fresh && current && !loading && !failed;
  useEffect(() => {
    if (look && more) void loadMore();
  }, [look, more, loadMore]);
  const mark = open && wrong(open);
  useEffect(() => {
    if (mark) void see(mark);
  }, [mark]);
  const name = open ? calledOf(open) : "Recording";
  return (
    // A line that crosses a very wide window is hard to follow.
    <div className="mx-auto max-w-6xl">
      <Breadcrumb className="mb-3 text-sm">
        <BreadcrumbList>
          <BreadcrumbItem>
            <BreadcrumbLink asChild>
              <button type="button" onClick={() => go("recordings")}>
                Recordings
              </button>
            </BreadcrumbLink>
          </BreadcrumbItem>
          <BreadcrumbSeparator />
          <BreadcrumbItem className="min-w-0">
            <BreadcrumbPage dir={readsFrom(name)} className="line-clamp-1 text-left font-sans wrap-anywhere">
              {name}
            </BreadcrumbPage>
          </BreadcrumbItem>
        </BreadcrumbList>
      </Breadcrumb>
      {open ? (
        <>
          <header className="mb-5 flex flex-wrap items-start gap-x-8 gap-y-4">
            <div className="flex min-w-80 flex-1 items-start gap-3.5">
              <AgentIcon agent={open.agent} size={38} />
              <div className="min-w-0 flex-1">
                <h1 className="m-0 text-2xl leading-8 font-bold tracking-tight">
                  <Cut dir={readsFrom(name)}>{name}</Cut>
                </h1>
                <p className="m-0 truncate text-sm text-muted-foreground">
                  {projectOf(open) && `${home(open.folder)} on `}
                  {open.computer}
                </p>
              </div>
            </div>
            <Times r={open} />
          </header>
          {/* Only this computer's own recorder says that one is open. */}
          {open.open && !open.ended && <Overloaded />}
          {/* Another recording begins at its top. */}
          <Detail key={open.key} behind={behind} recording={open} looking={handed?.looking} go={go} />
        </>
      ) : failed ? (
        <EmptyState
          kind="error"
          title="That recording could not be loaded"
          action={
            <Button type="button" variant="outline" onClick={() => void loadMore()}>
              Try again
            </Button>
          }
        >
          {failed}
        </EmptyState>
      ) : error ? (
        <Failed error={error} />
      ) : look && !more ? (
        <EmptyState
          title="That recording is no longer on this computer"
          action={
            <Button type="button" variant="outline" onClick={() => go("recordings")}>
              Back to recordings
            </Button>
          }
        >
          This computer keeps recordings for a month.
        </EmptyState>
      ) : (
        <Loader />
      )}
    </div>
  );
}

/**
 * The number beside the sidebar name: how many recordings the user has not opened yet that were changed after they were
 * written, or in which an agent read secrets or tried to (nothing when none).
 */
export function useCount(): number | undefined {
  const { data, again } = useRead(newestRecordings, NEWS);
  usePlan(again);
  const { data: had, again: look } = useRead(seen, []);
  useEffect(() => {
    window.addEventListener(SAW, look);
    return () => window.removeEventListener(SAW, look);
  }, [look]);
  const fresh = data && had && conversationsOf(data).filter((r) => wrong(r) && !had.includes(wrong(r)));
  return fresh?.length || undefined;
}

/** On top of every page but the list of recordings, which says it itself. */
export function Banner({ page, item }: { page: string; item?: string }) {
  return page === "recordings" && item === undefined ? null : <Asks page={page} />;
}

function Asks({ page }: { page: string }) {
  const plan = useRead(entitled, [], PLAN_NOW);
  const here = useHere();
  // It stays while the user moves between pages, so it looks again on each.
  const { again } = here;
  useEffect(again, [page, again]);
  const always = plan.data;
  useEffect(() => {
    // So that Rust knows it when the user quits.
    if (always !== undefined) readAfterQuit(always).catch(() => {});
  }, [always]);
  return plan.data === undefined ? null : <TopBanner here={here} free={!plan.data} />;
}

/** What agents did with secrets here in the last 30 days, for Home, which counts it. Null when nothing records them. */
export async function recorded(): Promise<Recorded[] | null> {
  const all = await call<Recorded[] | null>("plugin:recordings|recorded_here");
  return all && all.map((r) => ({ ...r, agent: called(r.agent) }));
}
