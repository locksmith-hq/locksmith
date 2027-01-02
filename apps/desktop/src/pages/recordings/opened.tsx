// One recording, opened.
import { useRead } from "../../lib/read";
import {
  Failed,
  PLAN_NOW,
  allRuns,
  entitled,
  lastTime,
  newerPage,
  recordingPage,
  type Recording,
  type Talk,
} from "./list";
import { conversationsOf, isMore, partOf, readNew, readOn, ready, toldOf, type Read } from "./recordings-conversations";
import { messageOf, remembered } from "../../lib/bridge";
import { matching, type Looking } from "./recordings-search";
import { type RefObject, useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useHold } from "./hold";
import { placesOf, type Lines, withOlder } from "./recordings-model";
import { beside, home, momentsOf, plural } from "./recordings-moments";
import { filesChanged, filesRead, folderOf, type Step } from "./recordings-steps";
import { agentOf } from "./recordings-table";
import { bare, missingIn, tracesOf, type Named } from "./traces";
import { useRows } from "./recording-findings";
import { exchangesOf } from "./exchanges";
import { Panel, type Scope } from "./panel";
import type { FactKind } from "./facts";
import { Loader } from "@locksmith-hq/ui/loader";
import { Button } from "@locksmith-hq/ui/button";
import { Appears } from "./moving";
import { Alert, AlertDescription } from "@locksmith-hq/ui/alert";
import { ArrowDown, FilePen, FileText, KeyRound, Radio, Terminal } from "lucide-react";
import { Fact, MomentItem } from "./moment-item";
import { Sites } from "./recordings-sites";
import { Timeline } from "@locksmith-hq/ui/timeline";
import { Conversation as Talked } from "./conversation";
import { stateOf } from "./recordings-state";
import { EmptyState } from "@locksmith-hq/ui/empty-state";
import { useHere } from "./this-computer";
import { Tooltip, TooltipContent, TooltipProvider, TooltipTrigger } from "@locksmith-hq/ui/tooltip";

/** Moments drawn before a button: an agent can do thousands of things. */
const MOMENTS = 100;
/** A line that crosses a very wide window is hard to follow. */
export const WIDE = "mx-auto w-full max-w-6xl";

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
export function Detail({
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
  // A conversation goes on at its end. What a search found has the newest on top.
  const { away, back } = useHold(page, "li", !only);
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
  const exchanges = useMemo(() => exchangesOf(story.talk, steps), [story, steps]);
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
  /** Where what came before is asked for: above a conversation, below what a search found. */
  const earlier = (
    <>
      {failed && <Failed error={failed} />}
      {(all.length > most || older) && (
        <div className={only ? "" : "mb-8"}>
          <OlderActions loading={loading} left={older} onClick={more} />
        </div>
      )}
    </>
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
    <>
      <Appears className={WIDE}>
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
            className="relative mb-3 flex cursor-pointer flex-wrap items-center gap-x-5 gap-y-1 rounded-lg border border-border bg-card px-4 py-2.5 text-sm text-muted-foreground hover:outline-2 hover:outline-(--brand-border) has-[button:focus-visible]:outline-2"
            aria-label="Summary"
            role="group"
            onClick={() => setOpened({ id: opened?.id, scope: "session" })}
          >
            <Button
              type="button"
              variant="ghost"
              aria-haspopup="dialog"
              // Without a finding the bar needs no words of its own, but the keyboard still opens it.
              className={
                found
                  ? `h-auto gap-1.5 p-0! font-semibold hover:bg-transparent ${gone ? "text-(--destructive-text) hover:text-(--destructive-text)" : "text-(--warning-text) hover:text-(--warning-text)"}`
                  : "sr-only"
              }
            >
              {found > 0 && <KeyRound className="size-3.5" aria-hidden="true" />}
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
      </Appears>
      <div className="relative -mx-8 -mb-7 flex min-h-64 flex-1 flex-col">
        <div data-scrolls className="relative min-h-0 flex-1 overflow-y-auto px-8 pt-3 pb-7">
          <div ref={page} className={WIDE}>
            <Appears>
              {!only && earlier}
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
                  exchanges={exchanges.slice(-most)}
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
              {only && earlier}
            </Appears>
          </div>
        </div>
        {away && !only && (
          <Appears className="pointer-events-none absolute inset-x-0 bottom-4 z-10 flex justify-center">
            <Button type="button" size="sm" className="pointer-events-auto shadow-md" onClick={back}>
              <ArrowDown aria-hidden="true" />
              Latest
            </Button>
          </Appears>
        )}
      </div>
      <Panel
        open={!!opened}
        onClose={() => setOpened(undefined)}
        scope={opened?.scope ?? "session"}
        onScope={(scope) => setOpened({ id: opened?.id, scope })}
        exchange={exchanges.find((x) => x.id === opened?.id)}
        answering={stateOf(recording) === "recording" && exchanges.at(-1)?.id === opened?.id}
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
    </>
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
export let wanted = "";
export const setWanted = (agent: string) => {
  wanted = agent;
};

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
              setWanted(agent.name);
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
