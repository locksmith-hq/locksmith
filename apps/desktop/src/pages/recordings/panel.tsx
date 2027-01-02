// The side panel of a recording: what a response, or the whole session, did with secrets, in which order its programs ran,
// and every command and tool call. The findings, both graphs and the box of facts show the same thing when one is picked.
import { useCallback, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { Button } from "@locksmith-hq/ui/button";
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from "@locksmith-hq/ui/collapsible";
import { Sheet, SheetBody, SheetContent, SheetHeader, SheetTitle } from "@locksmith-hq/ui/sheet";
import { Timeline } from "@locksmith-hq/ui/timeline";
import { ToggleGroup, ToggleGroupItem } from "@locksmith-hq/ui/toggle-group";
import { ChartNoAxesGantt, ChevronRight, Waypoints } from "lucide-react";
import { clock } from "../../lib/clock";
import { runsOf, allRuns } from "./execution";
import { ExecutionTimeline } from "./execution-timeline";
import type { Exchange } from "./exchanges";
import { figuresOf, stepsWith, type FactKind } from "./facts";
import { MomentItem } from "./moment-item";
import { Unfolds } from "./moving";
import { connectionsOf, pathOf } from "./path-layout";
import type { Picked } from "./picked";
import { FindingFacts, PartFacts, RunFacts } from "./picked-facts";
import { FindingsList, useRows, type Row } from "./recording-findings";
import { home, momentsOf, plural } from "./recordings-moments";
import type { Step } from "./recordings-steps";
import { SecretPath } from "./secret-path";
import { bare, tracesOf, worstFirst, type Named, type Trace } from "./traces";

export type Scope = "response" | "session";

/** Finds what did these, further back than what is loaded. Undefined when nobody here can say. */
export type Find = (named: Named) => Promise<Trace[] | undefined>;

/** So many are looked up by themselves. */
const LOOK_UP = 20;

/** What the summary names and what is loaded does not tell of, as far as it can be found. */
function useFurther(missing: Named[], find: Find, on: boolean, agent: string) {
  const [found, setFound] = useState<ReadonlyMap<string, Trace[]>>(() => new Map());
  const asked = useRef(new Set<string>());
  const key = JSON.stringify(missing);
  const latest = useRef(find);
  latest.current = find;
  useEffect(() => {
    if (!on) return;
    const all = (JSON.parse(key) as Named[]).slice(0, LOOK_UP);
    void (async () => {
      for (const one of all) {
        const id = JSON.stringify(one);
        if (asked.current.has(id)) continue;
        asked.current.add(id);
        // What cannot be found is still told, without what did it.
        const traces = (await latest.current(one).catch(() => undefined)) ?? [];
        setFound((had) => new Map(had).set(id, traces));
      }
    })();
  }, [key, on]);
  return useMemo(() => {
    const traces = missing.flatMap((m) => {
      const got = found.get(JSON.stringify(m));
      return got?.length ? got : [bare(m, agent)];
    });
    const looking = on && missing.slice(0, LOOK_UP).some((m) => !found.has(JSON.stringify(m)));
    return { traces: [...new Map(traces.map((t) => [t.id, t])).values()], looking };
  }, [missing, found, on, agent]);
}

/** Moments drawn before a button. */
const MOMENTS = 50;

export function Panel({
  open,
  onClose,
  scope,
  onScope,
  exchange,
  steps,
  totals,
  agent,
  working,
  filter,
  onFilter,
  missing,
  find,
  short,
  go,
  older,
}: {
  open: boolean;
  onClose: () => void;
  scope: Scope;
  onScope: (scope: Scope) => void;
  exchange?: Exchange;
  steps: Step[];
  /** What the whole recording amounts to, loaded or not. */
  totals: string[];
  agent: string;
  /** Whether the recording goes on. */
  working: boolean;
  /** Only what this icon counts. */
  filter?: FactKind;
  onFilter: (filter?: FactKind) => void;
  missing: Named[];
  find: Find;
  short: (path: string) => string;
  go: (page: string) => void;
  /** A button for the part that is not loaded. */
  older?: ReactNode;
}) {
  const session = scope === "session" || !exchange;
  return (
    <Sheet modal={false} open={open} onOpenChange={(to) => !to && onClose()}>
      <SheetContent
        className="gap-0 data-[side=right]:w-full data-[side=right]:sm:max-w-none data-[side=right]:min-[1000px]:w-[min(920px,64vw)]"
        aria-describedby={undefined}
        // Another response is picked while this stays open.
        onInteractOutside={(e) => e.preventDefault()}
      >
        <SheetHeader className="flex-row flex-wrap items-center gap-x-4 gap-y-2 border-b border-border py-3">
          <SheetTitle className="flex-1">{session ? "Session activity" : "Response activity"}</SheetTitle>
          {exchange && (
            <ToggleGroup
              type="single"
              variant="outline"
              size="sm"
              spacing={0}
              aria-label="Scope"
              value={session ? "session" : "response"}
              onValueChange={(to) => to && onScope(to as Scope)}
            >
              <ToggleGroupItem value="response">This response</ToggleGroupItem>
              <ToggleGroupItem value="session">Entire session</ToggleGroupItem>
            </ToggleGroup>
          )}
        </SheetHeader>
        {open && (
          <Body
            key={session ? "session" : exchange.id}
            session={session}
            steps={session ? steps : exchange.steps}
            title={exchange && !session ? `${clock(exchange.t * 1000)} to ${clock(exchange.until * 1000)}` : undefined}
            {...{ agent, working, filter, onFilter, missing, find, short, go }}
            totals={session ? totals : undefined}
            older={session ? older : undefined}
          />
        )}
      </SheetContent>
    </Sheet>
  );
}

const NONE: Named[] = [];

function Body({
  session,
  steps,
  title,
  totals,
  agent,
  working,
  filter,
  onFilter,
  missing,
  find,
  short,
  go,
  older,
}: {
  session: boolean;
  steps: Step[];
  title?: string;
  totals?: string[];
  agent: string;
  working: boolean;
  filter?: FactKind;
  onFilter: (filter?: FactKind) => void;
  missing: Named[];
  find: Find;
  short: (path: string) => string;
  go: (page: string) => void;
  older?: ReactNode;
}) {
  const here = useMemo(() => tracesOf(steps, agent), [steps, agent]);
  const { traces: further, looking } = useFurther(session ? missing : NONE, find, session, agent);
  const traces = useMemo(() => (further.length ? [...here, ...further].sort(worstFirst) : here), [here, further]);
  const rows = useRows(traces, home);
  // What did them is further back than what is loaded, and this computer cannot look it up.
  const far = !looking && rows.some((r) => !r.trace.uses.length);
  const figures = useMemo(() => figuresOf(steps, traces), [steps, traces]);
  const runs = useMemo(() => runsOf(steps, traces, agent), [steps, traces, agent]);
  const others = useMemo(() => connectionsOf(steps, traces, agent), [steps, traces, agent]);
  // What is known only by name has no way to draw.
  const routes = useMemo(() => rows.filter((r) => r.trace.uses.length > 0), [rows]);
  const [graph, setGraph] = useState<"path" | "time">();
  const path = routes.length > 0 || others.length > 0;
  const shown = graph ?? (routes.length > 0 || !runs.length ? "path" : "time");
  const [picked, setPicked] = useState<Picked>();

  const pickRow = (row: Row) => {
    const [use] = row.trace.uses;
    setPicked({ rows: [row.id], ...(use && { run: use.command }) });
  };
  const pickPart = (to: Picked) => {
    const commands = new Set(
      rows.filter((r) => to.rows.includes(r.id)).flatMap((r) => r.trace.uses.map((u) => u.command)),
    );
    // One command stands for the part in the other graph too.
    setPicked({ ...to, ...(commands.size === 1 && { run: [...commands][0]! }) });
  };
  const facts = useMemo(() => {
    if (!picked) return undefined;
    const mine = rows.filter((r) => picked.rows.includes(r.id));
    if (mine.length === 1) return <FindingFacts row={mine[0]!} />;
    if (picked.part) {
      const part = pathOf(routes, others).nodes.find((n) => n.id === picked.part);
      return part && <PartFacts part={part} rows={mine} />;
    }
    const run = allRuns(runs).find((r) => r.command === picked.run);
    return run && <RunFacts run={run} working={working} short={short} />;
  }, [picked, rows, routes, others, runs, working, short]);

  const secrets = filter === "sent" || filter === "read";
  const listed = secrets
    ? rows.filter((r) => (filter === "read" ? r.trace.outcome === "read" : ["sent", "maybe"].includes(r.trace.outcome)))
    : rows;
  const label = figures.find((f) => f.kind === filter)?.label;
  const everything = (
    <Button type="button" variant="link" size="sm" className="h-auto p-0" onClick={() => onFilter(undefined)}>
      Show all
    </Button>
  );
  const only = !secrets && filter ? filter : undefined;
  return (
    <SheetBody className="grid grid-cols-1 content-start gap-6 pt-4 pb-8">
      <div className="flex flex-wrap items-baseline gap-x-6 gap-y-1 text-sm">
        {title && <span className="text-muted-foreground">{title}</span>}
        {(totals ?? figures.filter((f) => f.kind !== "sent" && f.kind !== "read").map((f) => f.label)).map((label) => (
          <span key={label} className="text-muted-foreground">
            {label}
          </span>
        ))}
      </div>
      <section className="grid gap-2" aria-label="Recording findings">
        <div className="flex items-baseline gap-3">
          <h3 className="m-0 text-base font-semibold">Recording findings</h3>
          {secrets && label && (
            <span className="text-sm text-muted-foreground">
              {label} {everything}
            </span>
          )}
        </div>
        {listed.length > 0 ? (
          <FindingsList rows={listed} picked={picked?.rows ?? []} onPick={pickRow} go={go} looking={looking} />
        ) : (
          <p className="m-0 text-sm text-muted-foreground">
            No secret was accessed {session ? "in this session" : "in this response"}.
          </p>
        )}
        {far && older}
      </section>
      {(path || runs.length > 0) && (
        <section className="grid grid-cols-1 gap-2" aria-label="Activity">
          <div className="flex flex-wrap items-center gap-3">
            <h3 className="m-0 text-base font-semibold">Activity</h3>
            <ToggleGroup
              type="single"
              variant="outline"
              size="sm"
              spacing={0}
              aria-label="Graph"
              value={shown}
              onValueChange={(to) => to && setGraph(to as "path" | "time")}
            >
              <ToggleGroupItem value="path" disabled={!path}>
                <Waypoints aria-hidden="true" />
                Secret path
              </ToggleGroupItem>
              <ToggleGroupItem value="time" disabled={!runs.length}>
                <ChartNoAxesGantt aria-hidden="true" />
                Execution timeline
              </ToggleGroupItem>
            </ToggleGroup>
          </div>
          {shown === "path" ? (
            <SecretPath routes={routes} others={others} picked={picked} onPick={pickPart} />
          ) : (
            <ExecutionTimeline runs={runs} rows={rows} working={working} picked={picked} onPick={setPicked} />
          )}
        </section>
      )}
      {facts}
      <Commands
        key={only ?? ""}
        steps={only ? stepsWith(only, steps, traces) : steps}
        note={
          only && label ? (
            <>
              {label} {everything}
            </>
          ) : undefined
        }
        short={short}
        older={far ? undefined : older}
      />
    </SheetBody>
  );
}

/** Everything that was done, folded until it is asked for. `note`: what it is narrowed to. */
function Commands({
  steps,
  note,
  short,
  older,
}: {
  steps: Step[];
  note?: ReactNode;
  short: (path: string) => string;
  older?: ReactNode;
}) {
  const [open, setOpen] = useState(!!note);
  const [most, setMost] = useState(MOMENTS);
  const moments = useMemo(() => (open ? momentsOf(steps).reverse() : []), [open, steps]);
  const top = useRef<HTMLElement>(null);
  const narrowed = useRef(!!note);
  const into = useCallback((el: HTMLElement | null) => {
    top.current = el;
    if (el && narrowed.current) el.scrollIntoView({ block: "start" });
  }, []);
  const count = steps.filter((s) => s.kind !== "asked" && s.kind !== "agent").length;
  return (
    <Collapsible open={open} onOpenChange={setOpen} asChild>
      <section ref={into} className="border-t border-border pt-2" aria-label="Commands and tool calls">
        <CollapsibleTrigger asChild>
          <Button type="button" variant="ghost" className="-mx-2 h-9 w-[calc(100%+1rem)] justify-start gap-2 px-2">
            <ChevronRight className={`size-4 transition-transform ${open ? "rotate-90" : ""}`} aria-hidden="true" />
            <span className="text-base font-semibold">Commands and tool calls</span>
            <span className="ml-auto font-normal text-muted-foreground">{count.toLocaleString("en-US")}</span>
          </Button>
        </CollapsibleTrigger>
        <CollapsibleContent forceMount>
          <Unfolds open={open}>
            <div className="pt-3">
              {note && <p className="m-0 mb-3 text-sm text-muted-foreground">{note}</p>}
              <Timeline newestFirst aria-label="What the agent did">
                {moments.slice(0, most).map((m) => (
                  <MomentItem key={m.id} m={m} short={short} />
                ))}
              </Timeline>
              {moments.length > most && (
                <Button type="button" variant="outline" className="mt-4" onClick={() => setMost(most + MOMENTS)}>
                  Show {plural(Math.min(MOMENTS, moments.length - most), "more line")}
                </Button>
              )}
              {moments.length <= most && older}
            </div>
          </Unfolds>
        </CollapsibleContent>
      </section>
    </Collapsible>
  );
}
