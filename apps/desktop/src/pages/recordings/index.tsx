// Agent Audit: the recordings of what agents did on this computer, whatever the user's role. On Team and Enterprise the
// server keeps them, and those of other users and computers are in the console. On Free they never leave this computer.
// The window may not ask the API for the recordings paths, so the `recordings` Rust part asks for it with the user's
// sign-in and hands the JSON here (`src-tauri/src/recordings`).
// Secret values never arrive: the recorder removes them before a line is written, and this page shows only what it kept.
import { ACTIONS as DONE, WHEN, didOf, lookingIn, projectOf } from "./recordings-search";
import {
  ALL,
  Failed,
  HANDED,
  PLAN_NOW,
  SAW,
  TELLS,
  askedIn,
  called,
  entitled,
  newestRecordings,
  seen,
  type Handed,
  type Query,
  type Recorded,
  type Recording,
  type Talk,
  usePlan,
  useRecordings,
  wrong,
} from "./list";
import { FIRST_PAGE, OlderRecordings, RecordingsTable, type At, useNow } from "./recordings-table";
import { NEWS } from "./list";
import { setWanted, wanted } from "./opened";
import { call, remembered } from "../../lib/bridge";
import { STATUS, isAmong, isIdle, isIn, type State } from "./recordings-state";
import { useEffect, useMemo, useRef, useState } from "react";
import { useRead } from "../../lib/read";
import { ThisComputer, TopBanner, useHere } from "./this-computer";
import { readAfterQuit, usePauses } from "./after-quit";
import { conversationsOf } from "./recordings-conversations";
import { useHold } from "./hold";
import { useFlash, useOrder } from "./live";
import { Loader } from "@locksmith-hq/ui/loader";
import { EmptyState } from "@locksmith-hq/ui/empty-state";
import { motion } from "motion/react";
import { Overloaded } from "./late";
import { FilterBar } from "@locksmith-hq/ui/filter-bar";
import { InputGroup, InputGroupAddon, InputGroupInput } from "@locksmith-hq/ui/input-group";
import { ArrowDownWideNarrow, ArrowUp, Search } from "lucide-react";
import { Button } from "@locksmith-hq/ui/button";
import { plural } from "./recordings-moments";
import { Appears } from "./moving";
import { TimeStamp } from "@locksmith-hq/ui/time-stamp";

export { Item } from "./item";

const DID = Object.entries(DONE).flatMap(([did, label]) => (did === "secret" || did === "sent" ? [] : [label]));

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
const left = (): Left =>
  wanted
    ? { query: { words: "", picks: { agent: [wanted] } }, at: FIRST_PAGE, idle: false }
    : ((remembered().get(LEFT) as Left | undefined) ?? { query: ALL, at: FIRST_PAGE, idle: false });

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
    setWanted("");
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
  const { away, back } = useHold(page, "tbody > tr");
  const [pointing, setPointing] = useState(false);
  // What was remembered from the last visit is old: the first answer on this one orders it.
  const list = JSON.stringify([answers, picks.status, picks.secrets, idle, current]);
  const { rows, waiting, stale, sort } = useOrder(data ?? NONE, list, away || pointing || at.page > 1);
  useFlash(page, rows, list);
  const toTop = () => {
    back();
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
