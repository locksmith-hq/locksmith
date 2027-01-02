// The Activity pages: the audit ledger with filters. Connected to the API, every filter runs on the server
// (`GET /v1/audit/events`), so a filter reaches the whole ledger and not only the page loaded. On sample data the same
// picks filter the sample events in the browser.
import { isoUtc, localDay, localDayStart, localTime, shortWhen } from "./time";
import * as seed from "./data";
import type { Event, Secret } from "./data";
import {
  ACTOR_TYPES,
  AGENT_TYPES,
  EVENT_GROUPS,
  OUTCOMES,
  REFUSALS,
  WINDOWS,
  auditFilterOf,
  clientOf,
  eventLabel,
  matchesSample,
  type Lookup,
  type Picks,
} from "./activityFilter";
import { auditIds, isLive, refName, remote, targetName, write } from "./live";
import { Fragment, useEffect, useMemo, useRef, useState } from "react";
import { EventGroup } from "@locksmith-hq/ui/event-group";
import type { AuditCategory } from "@locksmith/control-plane-client";
import { FilterBar, type Filter, type FilterValue } from "@locksmith-hq/ui/filter-bar";
import { Head, warn } from "./kit";
import { InputGroup, InputGroupAddon, InputGroupInput } from "@locksmith-hq/ui/input-group";
import { History, Search } from "lucide-react";
import { EmptyState } from "@locksmith-hq/ui/empty-state";
import { Button } from "@locksmith-hq/ui/button";
import { useScope } from "./scope";
import { PaidAction } from "./PaidAction";
import { toast } from "sonner";
import { saveFile } from "./audit-export";

export { eventLabel } from "./activityFilter";

const LOG_KIND = {
  allowed: {
    mk: "size-[7px] rounded-full bg-(--live) opacity-80",
    what: "font-medium",
    tgt: "text-muted-foreground",
  },
  pending: {
    mk: "size-[7px] rounded-full border-[1.5px] border-muted-foreground",
    what: "font-medium",
    tgt: "text-muted-foreground",
  },
  blocked: {
    mk: "size-2 rotate-45 rounded-[1px] border-[1.5px] border-(--warning)",
    what: "font-semibold text-(--warning-text)",
    tgt: "text-(--warning-text)",
  },
  revoked: {
    mk: "h-0.5 w-2 rounded-[1px] bg-(--destructive)",
    what: "font-medium text-(--destructive-text)",
    tgt: "text-muted-foreground",
  },
} as const;

/** The time of an event: the clock today, with the date before that, in the zone the viewer chose. */
const when = (ts: number) => shortWhen(ts);

/** The ledger's columns: when, the mark, what happened, what it was about and who did it. */
const LOG_COLS =
  "grid grid-cols-[112px_8px_190px_minmax(0,1fr)_minmax(0,190px)] items-center gap-x-3 max-[1100px]:grid-cols-[112px_8px_170px_minmax(0,1fr)_minmax(0,150px)] max-[860px]:grid-cols-[112px_8px_minmax(0,1fr)]";

/** The day a row falls on, said the way a reader thinks of it: today, yesterday, then the date. */
const dayName = (ts: number) => {
  const start = localDayStart(Date.now() / 1000);
  if (ts >= start) return "Today";
  if (ts >= localDayStart(Date.now() / 1000, 1)) return "Yesterday";
  return localDay(ts);
};

/** What went wrong on a recorded computer. The recorder did its work, so the outcome is `ok`. */
const ALARMING = new Set(["recording.secret_read", "recording.changed", "recording.cut", "recorder.quiet"]);

/**
 * Runs of the same thing by the same actor on one day, three or more in a row; every other event is alone. So is one
 * with a recording: a run has no place for the link to it.
 */
export function runsOf(events: Event[]): Event[][] {
  const same = (a: Event, b: Event) =>
    a.actor === b.actor &&
    a.label === b.label &&
    a.outcome === b.outcome &&
    a.target === b.target &&
    a.host === b.host &&
    a.about === b.about &&
    !a.recording &&
    !b.recording &&
    dayName(a.at) === dayName(b.at);
  const runs: Event[][] = [];
  for (const e of events) {
    const run = runs.at(-1);
    if (run && same(run[0]!, e)) run.push(e);
    else runs.push([e]);
  }
  return runs.flatMap((r) => (r.length > 2 ? [r] : r.map((e) => [e])));
}

/**
 * The ledger rows, newest first, with the names the console knows in place of ids. `framed` sets them in a card with
 * a header row and a line for each day, the way the gateway's other lists look; without it they stay bare lines.
 */
const Log = ({ events, framed }: { events: Event[]; framed?: boolean }) => {
  const pad = framed ? "px-4" : "px-2.5";
  const rows = (framed ? runsOf(events) : events.map((e) => [e])).map((run, i, runs) => {
    const e = run[0]!;
    const label = eventLabel(e.label, e.outcome);
    const kind =
      e.outcome === "pending"
        ? "pending"
        : e.outcome === "ok"
          ? /revoked|removed|deleted|blocked/i.test(label) || ALARMING.has(e.label)
            ? "revoked"
            : "allowed"
          : "blocked";
    const k = LOG_KIND[kind];
    const about = [e.about ?? (e.target && targetName(e.target)), e.host].filter(Boolean).join(" → ");
    const target = [about, e.approvedBy && `approved by ${refName(e.approvedBy)}`].filter(Boolean).join(", ");
    const day = dayName(e.at);
    const prev = runs[i - 1]?.[0];
    const newDay = framed && (!prev || dayName(prev.at) !== day);
    return (
      <Fragment key={e.seq}>
        {newDay && (
          <li
            aria-hidden="true"
            className={`border-t border-border bg-muted/40 ${pad} py-1.5 text-xs font-medium text-muted-foreground`}
          >
            {day}
          </li>
        )}
        {run.length > 1 ? (
          <li data-kind={kind} className="border-t border-border">
            <EventGroup
              icon={<span className={`${k.mk} mx-2.5`} aria-hidden="true" />}
              title={`${refName(e.actor)}: ${label}${target ? `, ${target}` : ""}`}
              span={`${localTime(run.at(-1)!.at)} to ${localTime(e.at)}`}
              events={run.map((x) => ({
                when: localTime(x.at),
                what: `#${x.seq} ${label}`,
                refused: REFUSALS.has(x.outcome),
              }))}
            />
          </li>
        ) : (
          <li
            data-kind={kind}
            className={`${LOG_COLS} min-h-[34px] border-t border-border ${pad} text-[13px] hover:bg-accent max-[860px]:py-1.5 ${framed ? "min-h-[38px]" : "last:border-b"}`}
          >
            <time className="mono whitespace-nowrap text-muted-foreground" dateTime={isoUtc(e.at)} title={isoUtc(e.at)}>
              {framed ? localTime(e.at) : when(e.at)}
            </time>
            <span className={k.mk} aria-hidden="true" />
            <span className={`truncate ${k.what}`} title={e.label}>
              {label}
            </span>
            {/* On a phone the row has room only for the time and the label: what it is about goes on a line under them. */}
            <span
              className={`mono min-w-0 truncate max-[860px]:col-start-3 max-[860px]:text-xs ${target ? "" : "max-[860px]:hidden"} ${k.tgt}`}
              title={target}
            >
              {e.recording ? (
                <a href={`#/access/recordings/${e.recording}`}>{target || "Open the recording"}</a>
              ) : (
                target
              )}
            </span>
            <span
              className="min-w-0 truncate text-right text-[12.5px] text-muted-foreground max-[860px]:hidden"
              title={e.actor}
            >
              {refName(e.actor)}
            </span>
          </li>
        )}
      </Fragment>
    );
  });
  if (!framed)
    return (
      <ol className="m-0 list-none p-0" aria-label="Activity">
        {rows}
      </ol>
    );
  return (
    <div className="overflow-hidden rounded-[var(--radius-lg)] border border-border bg-card">
      <div
        aria-hidden="true"
        className={`${LOG_COLS} ${pad} py-2.5 text-xs font-medium text-muted-foreground max-[860px]:hidden`}
      >
        <span>Time</span>
        <span />
        <span>Event</span>
        <span>Details</span>
        <span className="text-right">By</span>
      </div>
      {/* The header row is only drawn on wide screens; a phone shows the first day's line at the top instead. */}
      <ol className="m-0 list-none p-0 max-[860px]:[&>li:first-child]:border-t-0" aria-label="Activity">
        {rows}
      </ol>
    </div>
  );
};

const uniq = (xs: string[]) => [...new Set(xs.filter(Boolean))].sort((a, b) => a.localeCompare(b));

/** What an empty ledger says, by the part of the console it is in. */
const EMPTY: Record<AuditCategory | "all", [title: string, body: string]> = {
  secrets: ["No secret activity yet", "Changes to secrets, and who can use them, show here as they happen."],
  gateway: [
    "No agent activity yet",
    "What agents do through Locksmith, and changes to agents, grants and bindings, show here as they happen.",
  ],
  workspace: [
    "No workspace activity yet",
    "The next sign-in, invite or settings change is recorded here, with who did it and when.",
  ],
  all: ["No activity yet", "Everything that happens in this workspace shows here as it happens."],
};

/** The live lookup: the names on screen and the ids the control plane gave them. */
const lookup = (): Lookup => ({
  agents: seed.agents,
  members: seed.members.filter((m) => !m.invited),
  secrets: seed.secrets,
  agentIds: auditIds.agent,
  memberIds: auditIds.member,
  projectIds: auditIds.project,
  envIds: auditIds.env,
});

/**
 * The ledger with a search, filter chips and a time window. `area` is the part of the console the page belongs to:
 * the server returns only its events, and only the filters that make sense there are offered. `scope` limits it to
 * some projects (one inside a project); the Project filter is then offered only when there is more than one.
 */
export function ActivityLog({
  area,
  scope,
  session,
  start,
  startEmpty,
  framed,
}: {
  area?: AuditCategory;
  scope?: string[];
  session?: string;
  start?: FilterValue;
  /** What the page says when nothing matches the filters it opened with (`start`), untouched. */
  startEmpty?: [string, string];
  /** Set the rows in a card with a header row and a line for each day. */
  framed?: boolean;
}) {
  const [f, setF] = useState<FilterValue>(start ?? {});
  const [text, setText] = useState("");
  const [q, setQ] = useState("");
  // The search runs once typing stops for a moment, so each key press is not a request.
  useEffect(() => {
    const t = setTimeout(() => setQ(text), 300);
    return () => clearTimeout(t);
  }, [text]);

  const l = useMemo(lookup, []);
  const picks: Picks = {
    f,
    q,
    ...(scope ? { scope } : {}),
    ...(area ? { area } : {}),
  };
  const live = isLive();
  const picked = live ? auditFilterOf(picks, l) : null;
  // From a session page: only that session's gateway events.
  const server = picked && session ? { ...picked, session: [session] } : picked;
  const key = JSON.stringify(server);

  const [rows, setRows] = useState<{
    key: string;
    events: Event[];
    next: string | null;
  } | null>(null);
  const [busy, setBusy] = useState(false);
  const asked = useRef(0);
  useEffect(() => {
    if (!live) return;
    const n = ++asked.current;
    if (server === null) {
      setRows({ key, events: [], next: null });
      return;
    }
    setBusy(true);
    remote
      .auditPage(server, null)
      .then(
        (page) => {
          if (n === asked.current) setRows({ key, ...page });
        },
        (e: unknown) => warn(e instanceof Error ? e.message : String(e)),
      )
      .finally(() => n === asked.current && setBusy(false));
    // `key` is the server filter: a new one is a new query.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [live, key]);

  const older = () => {
    if (!rows?.next || !server) return;
    const at = rows;
    setBusy(true);
    remote
      .auditPage(server, at.next)
      .then(
        (page) =>
          setRows((r) =>
            r === at
              ? {
                  key: at.key,
                  events: [...at.events, ...page.events],
                  next: page.next,
                }
              : r,
          ),
        (e: unknown) => warn(e instanceof Error ? e.message : String(e)),
      )
      .finally(() => setBusy(false));
  };

  const projects = uniq(seed.projects.map((p) => p.id)).filter((p) => !scope?.length || scope.includes(p));
  const inScope = (s: Secret) => !scope?.length || scope.includes(s.project);
  // Agents act only through the gateway, and only secrets have a project, environment or name.
  const agents = !area || area === "gateway";
  const places = area !== "workspace";
  const filters: Filter[] = [
    {
      key: "event",
      label: "Event",
      options: EVENT_GROUPS.filter(([, , a]) => !area || a === area).map(([g]) => g),
    },
    { key: "outcome", label: "Outcome", options: OUTCOMES.map(([o]) => o) },
    {
      key: "by",
      label: "Actor",
      options: ACTOR_TYPES.filter(([, t]) => agents || t !== "agent").map(([t]) => t),
    },
    {
      key: "person",
      label: "User",
      options: uniq(l.members.map((m) => m.email)),
    },
    ...(agents
      ? [
          {
            key: "agent",
            label: "Agent",
            options: uniq(l.agents.map((a) => a.name)),
          },
          {
            key: "agentType",
            label: "Agent type",
            options: [AGENT_TYPES.person, AGENT_TYPES.agent_identity],
          },
          {
            key: "client",
            label: "Client",
            options: uniq(l.agents.map(clientOf)),
          },
        ]
      : []),
    ...(places && projects.length > 1 ? [{ key: "project", label: "Project", options: projects }] : []),
    ...(places
      ? [
          {
            key: "env",
            label: "Environment",
            options: uniq(l.secrets.filter(inScope).map((s) => s.env)),
          },
          {
            key: "secret",
            label: "Secret",
            options: uniq(l.secrets.filter(inScope).map((s) => s.name)),
          },
        ]
      : []),
    {
      key: "when",
      label: "When",
      options: WINDOWS.map(([w]) => w),
      single: true,
    },
  ].filter((x) => x.options.length > 0);

  const events = live
    ? rows?.key === key
      ? rows.events
      : []
    : session
      ? []
      : seed.events.filter((e) => matchesSample(e, picks, l));
  const loading = live && (rows?.key !== key || (busy && !rows?.events.length));
  const filtered = Object.keys(f).length > 0 || text.trim() !== "" || q.trim() !== "";
  // Nothing recorded at all: filters would have nothing to narrow, so the page says what will show up instead.
  const bare = !loading && events.length === 0 && !filtered;
  // A view that opens with its own filters (Blocked) and finds nothing has nothing to clear: say what would show here.
  const untouched =
    start !== undefined && JSON.stringify(f) === JSON.stringify(start) && text.trim() === "" && q.trim() === "";
  const quiet = !loading && events.length === 0 && untouched && startEmpty !== undefined;
  const [emptyTitle, emptyBody] = session
    ? ["No actions in this session", "What the agent does through Locksmith in this session shows here."]
    : EMPTY[area ?? "all"];

  return (
    <>
      {session && (
        <p className="m-0 mb-3 flex flex-wrap items-center gap-2 text-[13px] text-muted-foreground">
          Showing one session&apos;s actions.
          <a href={`#/access/sessions/${encodeURIComponent(session)}`}>Open the session</a>
          <a href="#/access/activity">Show all activity</a>
        </p>
      )}
      {!bare && (
        <FilterBar className="mb-4" filters={filters} defaultValue={f} onChange={setF}>
          <InputGroup className="h-8 w-64">
            <InputGroupAddon>
              <Search />
            </InputGroupAddon>
            <InputGroupInput
              type="search"
              aria-label="Search activity"
              placeholder={
                area === "secrets"
                  ? "Secret or user"
                  : area === "workspace"
                    ? "User or group"
                    : "Agent, secret, user or host"
              }
              value={text}
              onChange={(e) => setText(e.target.value)}
            />
          </InputGroup>
        </FilterBar>
      )}
      {loading ? (
        <p className="m-0 border-t border-border px-2.5 py-3 text-muted-foreground" role="status">
          Loading activity…
        </p>
      ) : quiet ? (
        <EmptyState size="compact" icon={<History />} title={startEmpty[0]}>
          {startEmpty[1]}
        </EmptyState>
      ) : events.length === 0 && filtered ? (
        <EmptyState kind="no-results" size="compact" title="No activity matches">
          Clear the filters or the search to see everything.
        </EmptyState>
      ) : bare ? (
        <EmptyState size="compact" icon={<History />} title={emptyTitle}>
          {emptyBody}
        </EmptyState>
      ) : (
        <Log events={events} framed={framed} />
      )}
      {live && rows?.key === key && rows.next && (
        <Button variant="outline" size="sm" type="button" className="mt-3" disabled={busy} onClick={older}>
          Load older
        </Button>
      )}
    </>
  );
}

/** The picks behind `#/access/activity/blocked`: every secret use the gateway refused (it was Allowed hosts' list). */
const BLOCKED: FilterValue = {
  event: ["Secret use by agents"],
  outcome: ["Refused or failed"],
};
const BLOCKED_EMPTY: [string, string] = [
  "Nothing was refused",
  "When Locksmith refuses an agent's use of a secret, it shows here.",
];

/**
 * The Agent Gateway's Activity page: what agents did through the gateway and the changes to agents, sessions, grants
 * and bindings. `blocked` opens it on the gateway's refused calls.
 */
/** `project`: the project in the header's scope; only its events are listed. */
export function Activity({ session, blocked }: { session?: string; blocked?: boolean }) {
  const { project } = useScope();
  return (
    <section>
      <Head title="Activity" />
      <ActivityLog
        key={`${session ?? ""}${blocked ? ":blocked" : ""}`}
        area="gateway"
        framed
        {...(project ? { scope: [project] } : {})}
        {...(session ? { session } : {})}
        {...(blocked ? { start: BLOCKED, startEmpty: BLOCKED_EMPTY } : {})}
      />
    </section>
  );
}

/** Administration's Activity page: sign-ins, users, invites, groups, roles and workspace settings. */
/**
 * The workspace's audit log, with what an admin does with it: export the ledger as a file (every plan) and stream it
 * to their own SIEM (Enterprise). Both used to sit on a Settings tab of their own, apart from the log they act on.
 */
export function WorkspaceActivity() {
  return (
    <section>
      <Head title="Activity">
        <AuditExport />
        <PaidAction feature="streaming" label="Audit streaming" />
      </Head>
      <ActivityLog area="workspace" />
    </section>
  );
}

/** Export the audit ledger as a file, with its proof that nothing was changed. In every plan. */
function AuditExport() {
  const [exporting, setExporting] = useState(false);
  const run = () => {
    setExporting(true);
    write(
      (r) => r.exportAudit(),
      (file) => {
        setExporting(false);
        if (!file) return toast("The sample workspace has no audit ledger to export.");
        saveFile(file.name, file.text);
        toast.success(
          file.broken === null
            ? `Exported ${file.events} audit events. Every event links to the one before it.`
            : `Exported ${file.events} audit events, but the chain does not link at event ${file.broken}. Tell your security team.`,
        );
      },
      (m) => {
        setExporting(false);
        warn(m);
      },
    );
  };
  return (
    <Button variant="outline" size="sm" type="button" onClick={run} disabled={exporting}>
      {exporting ? "Exporting…" : "Export"}
    </Button>
  );
}
