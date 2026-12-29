// The session page: one agent session and what the agent did in it through Locksmith. Connected, the actions are the
// ledger events the gateway tagged with the session (`GET /v1/audit/events?session=<id>`): each call with its time,
// what it was (method and host, Git fetch or push, AWS region, MCP tool), the secret it used and how it ended. The
// ledger holds no value, header, body, path or query string, so neither does this page.
import { shortWhen } from "./time";
import { useEffect, useRef, useState } from "react";
import type { ReactNode } from "react";
import { ArrowRight, Ban, CircleCheck, CircleX, Clock, KeyRound, Terminal } from "lucide-react";
import { cn } from "cn";
import { AgentLogo, agentLogoFor } from "@locksmith-hq/ui/agent-logo";
import { Badge } from "@locksmith-hq/ui/badge";
import { Button } from "@locksmith-hq/ui/button";
import { Card } from "@locksmith-hq/ui/card";
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from "@locksmith-hq/ui/collapsible";
import { ConfirmDialog } from "@locksmith-hq/ui/confirm-dialog";
import { EmptyState } from "@locksmith-hq/ui/empty-state";
import { Facts } from "@locksmith-hq/ui/facts";
import { KindIcon } from "@locksmith-hq/ui/kind-icon";
import { FilterBar, type FilterValue } from "@locksmith-hq/ui/filter-bar";
import { LiveDot } from "@locksmith-hq/ui/live-dot";
import { Timeline } from "@locksmith-hq/ui/timeline";
import { AgentName, agentTitle } from "./agentName";
import type { AuditFilter } from "@locksmith/control-plane-client";
import type { Agent, Session } from "./data";
import * as seed from "./data";
import { Crumbs, Head, SectionHead, ago, warn } from "./kit";
import { approverOf, isLive, refName, remote } from "./live";
import {
  ACTION_RESULTS,
  ACTION_TYPES,
  actionFilterOf,
  extraOf,
  filterSample,
  foldAttempts,
  resultOf,
  sampleActions,
  titleOf,
  toneOf,
  type Action,
} from "./session-actions";
import { KIND, capital, sessionEnd, personOf } from "./Sessions";

export interface SessionPageDb {
  sessions: Session[];
  agents: Agent[];
  revoke: (ids: string[]) => void;
}

/** The time of an action: hours, minutes and seconds today, with the date before that, in the zone the viewer chose. */
const when = (ts: number) => shortWhen(ts, { seconds: true });

/** The ledger reference of a sample session's secret, found by its name in the session's project and environment. */
const secretRef = (s: Session) => (name: string) => {
  const found = seed.secrets.find((x) => x.name === name && x.project === s.project && x.env === s.env);
  return found ? `secret:${found.id}` : undefined;
};

const agentHref = (name: string) => `#/access/agents/${encodeURIComponent(name)}`;

/** The icon of an action, from the area of its ledger code: `git.push` is Git. */
const KIND_OF: Record<string, string> = { relay: "http", git: "git", aws: "aws", gcp: "aws", db: "db", mcp: "mcp" };
function iconOf(code: string): ReactNode {
  const area = code.split(".")[0]!;
  if (area === "ssh") return <Terminal />;
  if (area === "agent") return <Ban />;
  return <KindIcon kind={KIND_OF[area]} />;
}

/** How an action ended, as an icon before the words. */
const RESULT_ICON = { ok: CircleCheck, wait: Clock, bad: CircleX } as const;

/** What an action came to and used, on one line, with its ledger entry as stored (ids, codes, the chain digest). */
function ActionDetail({ a, session }: { a: Action; session: string }) {
  const [open, setOpen] = useState(false);
  const tone = toneOf(a);
  const Result = RESULT_ICON[tone === "danger" ? "bad" : tone === "warning" ? "wait" : "ok"];
  const secret = a.secret ? refName(a.secret) : null;
  const cut = secret ? secret.lastIndexOf("/") : -1;
  const { approvedBy } = approverOf(a.attrs);
  const notes = [approvedBy && `approved by ${refName(approvedBy)}`, ...extraOf(a)].filter(Boolean).join(" · ");
  return (
    <Collapsible open={open} onOpenChange={setOpen}>
      <div className="flex flex-wrap items-center gap-x-4 gap-y-1">
        <span
          className={cn(
            "inline-flex items-center gap-1.5",
            tone === "danger" && "text-(--destructive-text)",
            tone === "warning" && "text-(--warning-text)",
          )}
        >
          <Result aria-hidden className={cn("size-3.5 shrink-0", !tone && "text-(--live-text)")} />
          {resultOf(a)}
        </span>
        {secret && (
          <span className="inline-flex min-w-0 items-center gap-1.5">
            <KeyRound aria-hidden className="size-3.5 shrink-0" />
            <span className="wrap-anywhere">
              <span className="font-medium text-foreground">{secret.slice(cut + 1)}</span>
              {cut > 0 && ` in ${secret.slice(0, cut).replaceAll("/", " / ")}`}
            </span>
          </span>
        )}
        {notes && <span>{notes}</span>}
        <CollapsibleTrigger asChild>
          <Button variant="link" size="sm" type="button" className="ml-auto h-auto p-0 text-xs">
            {open ? "Hide ledger entry" : `Ledger entry #${a.seq}`}
          </Button>
        </CollapsibleTrigger>
      </div>
      <CollapsibleContent>
        <Facts
          className="mt-2"
          items={[
            { label: "Event", value: <span className="mono">{a.kind}</span> },
            { label: "Outcome", value: <span className="mono">{a.outcome}</span> },
            { label: "Position", value: `#${a.seq} in the workspace's chain` },
            { label: "Event id", value: <span className="mono">{a.id}</span> },
            {
              label: "Attributes",
              value: <span className="mono wrap-anywhere">{JSON.stringify(a.attrs)}</span>,
            },
            { label: "Digest", value: <span className="mono wrap-anywhere">{a.digest}</span> },
            {
              label: "Activity",
              value: (
                <a href={`#/access/activity/session/${encodeURIComponent(session)}`}>Open this session in Activity</a>
              ),
            },
          ]}
        />
      </CollapsibleContent>
    </Collapsible>
  );
}

/** One timeline item for an action: the icon of what it was, and red or amber when it did not go through. */
function item(a: Action, session: string) {
  const tone = toneOf(a);
  return {
    key: a.id,
    icon: iconOf(a.kind),
    title: titleOf(a),
    when: when(a.at),
    ...(tone && { tone }),
    children: <ActionDetail a={a} session={session} />,
  };
}

/** One page of a session's actions for a filter, from the API or, on sample data, made up from the session. */
type LoadActions = (filter: AuditFilter, cursor: string | null) => Promise<{ actions: Action[]; next: string | null }>;

/** The actions, filtered by type and result on the server, newest first, page by page. */
function Actions({ id, load }: { id: string; load: LoadActions }) {
  const [f, setF] = useState<FilterValue>({});
  const filter = actionFilterOf(f["type"] ?? [], f["result"] ?? []);
  const key = JSON.stringify(filter);
  const [rows, setRows] = useState<{ key: string; actions: Action[]; next: string | null } | null>(null);
  const [busy, setBusy] = useState(false);
  const asked = useRef(0);
  useEffect(() => {
    const n = ++asked.current;
    setBusy(true);
    load(filter, null)
      .then(
        (page) => n === asked.current && setRows({ key, ...page }),
        (e: unknown) => warn(e instanceof Error ? e.message : String(e)),
      )
      .finally(() => n === asked.current && setBusy(false));
    // `key` is the filter: a new one is a new query.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [id, key]);
  const older = () => {
    if (!rows?.next) return;
    const at = rows;
    setBusy(true);
    load(filter, at.next)
      .then(
        (page) =>
          setRows((r) => (r === at ? { key: at.key, actions: [...at.actions, ...page.actions], next: page.next } : r)),
        (e: unknown) => warn(e instanceof Error ? e.message : String(e)),
      )
      .finally(() => setBusy(false));
  };
  const shown = rows?.key === key ? foldAttempts(rows.actions) : [];
  const filtered = Object.keys(f).length > 0;
  return (
    <>
      <FilterBar
        className="mb-4"
        onChange={setF}
        filters={[
          { key: "type", label: "Type", options: ACTION_TYPES.map(([t]) => t) },
          { key: "result", label: "Result", options: ACTION_RESULTS.map(([r]) => r) },
        ]}
      />
      {rows?.key !== key ? (
        <p className="m-0 py-3 text-muted-foreground" role="status">
          Loading actions…
        </p>
      ) : shown.length === 0 ? (
        filtered ? (
          <EmptyState kind="no-results" size="compact" title="No action matches">
            Clear the filters to see everything this session did.
          </EmptyState>
        ) : (
          <EmptyState kind="first-use" size="compact" title="No actions recorded for this session">
            Calls are listed here from the moment Locksmith names the session on each one. Older calls are in Activity,
            under the agent.
          </EmptyState>
        )
      ) : (
        <Timeline items={shown.map((a) => item(a, id))} aria-label="What the agent did" />
      )}
      {rows?.key === key && rows.next && (
        <Button variant="outline" size="sm" type="button" className="mt-4" disabled={busy} onClick={older}>
          Load older
        </Button>
      )}
    </>
  );
}

/**
 * `#/access/sessions/<id>`. Connected, the session is read from the API (at any age, so a link from Activity or an
 * older session still opens); on sample data it is one of the sample sessions, with no recorded actions.
 */
export function SessionPage({ id, db }: { id: string; db: SessionPageDb }) {
  const live = isLive();
  const known = db.sessions.find((s) => s.id === id);
  const [read, setRead] = useState<Session | null | undefined>(live ? undefined : (known ?? null));
  const [asking, setAsking] = useState(false);
  useEffect(() => {
    if (!live) return;
    let on = true;
    remote.session(id).then(
      (s) => on && setRead(s),
      () => on && setRead(null),
    );
    return () => {
      on = false;
    };
  }, [id, live, known?.state]);
  const s = read ?? (read === undefined ? known : undefined);
  const trail: [string, string?][] = [["Sessions", "#/access/sessions"], [s ? s.agent : "Session"]];

  if (!s)
    return (
      <section>
        <Crumbs trail={trail} />
        {read === undefined ? (
          <p className="m-0 text-muted-foreground" role="status">
            Loading session…
          </p>
        ) : (
          <EmptyState kind="no-results" title="This session isn't here">
            It may belong to an agent you can't see, or the link is wrong. <a href="#/access/sessions">See sessions</a>
          </EmptyState>
        )}
      </section>
    );

  const agent = db.agents.find((a) => a.name === s.agent);
  const p = agent?.profile;
  const type = p?.type ?? (agent?.icon === "s_claude" ? "person" : "agent_identity");
  const isLiveSession = s.state === "active";
  const secretNames = s.secrets.filter((n) => n !== "Agent MCP");
  const uses = s.project ? `${secretNames.join(", ")} in ${s.project} / ${s.env}` : secretNames.join(", ");
  const kinds = s.kinds ?? (s.kind ? [s.kind] : []);
  const facts: { label: string; value: ReactNode }[] = [];
  const add = (label: string, value: ReactNode) => {
    if (value !== null && value !== undefined && value !== "") facts.push({ label, value });
  };
  add("Agent", type === "person" ? `${personOf(agent)}'s agent` : "Agent identity");
  add(
    "Use",
    kinds.length ? (
      <span className="inline-flex flex-wrap items-center gap-x-3 gap-y-1">
        {kinds.map((k) => (
          <span key={k} className="inline-flex items-center gap-1.5">
            <KindIcon kind={k} className="size-3.5 text-muted-foreground" />
            {KIND[k] ?? k}
          </span>
        ))}
      </span>
    ) : null,
  );
  add(secretNames.length > 1 ? "Secrets" : "Secret", secretNames.length ? uses : null);
  add("Started", `${when(s.started)}, ${ago(s.started)}`);
  add("Last call", ago(s.lastSeen));
  add("Calls", s.calls !== undefined ? s.calls.toLocaleString() : null);
  if (!isLiveSession)
    add(
      s.state === "blocked" ? "Agent" : "Ended",
      s.state === "blocked"
        ? "Blocked for now: refused until the block ends"
        : `${capital(s.state)} ${when(sessionEnd(s))}`,
    );
  add("Address", s.ip && <span className="mono">{s.ip}</span>);
  add("User-Agent", s.userAgent && <span className="mono wrap-anywhere">{s.userAgent}</span>);
  add("Conversation", s.conversation && <span className="mono wrap-anywhere">{s.conversation}</span>);
  add("Session", <span className="mono">{s.id}</span>);

  return (
    <section>
      <Crumbs trail={trail} />
      <Head title={`Session of ${agentTitle(s.agent, agent)}`}>
        {seed.isOpen(s) && (
          <Button
            variant="outline"
            className="text-(--destructive-text)"
            type="button"
            title="Stops this session's token within 10 seconds. The agent keeps its sign-in."
            onClick={() => setAsking(true)}
          >
            Revoke session
          </Button>
        )}
        {agent && (
          <Button variant="outline" asChild>
            <a href={agentHref(s.agent)}>
              Open agent
              <ArrowRight />
            </a>
          </Button>
        )}
      </Head>
      <ConfirmDialog
        danger
        open={asking}
        onClose={() => setAsking(false)}
        onConfirm={() => db.revoke([s.id])}
        title="Revoke this session?"
        confirmLabel="Revoke session"
      >
        The agent loses this token within 10 seconds. It keeps its sign-in and grants, so if it calls again it opens a
        new session. To keep it out, block the agent.
      </ConfirmDialog>

      <div className="grid items-start gap-5 min-[960px]:grid-cols-[minmax(280px,360px)_minmax(0,1fr)]">
        <Card variant="panel" className="min-w-0 p-5" aria-label="About this session">
          <div className="mb-4 flex items-center gap-3">
            <AgentLogo logo={p?.logo ?? agentLogoFor(p?.product, s.agent) ?? null} type={type} size={36} />
            <div className="min-w-0">
              <a
                href={agentHref(s.agent)}
                className="flex min-w-0 items-center gap-2 font-semibold text-foreground no-underline hover:underline"
              >
                <AgentName name={s.agent} agent={agent} />
                {isLiveSession && <LiveDot label="Live" className="shrink-0" />}
              </a>
              <span className="text-[13px] text-muted-foreground">{p?.product ?? uses}</span>
            </div>
            {s.state === "revoked" && (
              <Badge variant="destructive" className="ml-auto shrink-0">
                Revoked
              </Badge>
            )}
          </div>
          <Facts items={facts} />
        </Card>
        <div className="min-w-0">
          <SectionHead inset>
            <h2>Actions</h2>
          </SectionHead>
          {live ? (
            <Actions id={s.id} load={(f, cursor) => remote.sessionActions(s.id, f, cursor)} />
          ) : (
            <>
              <Actions
                id={s.id}
                load={(f) => Promise.resolve({ actions: filterSample(sampleActions(s, secretRef(s)), f), next: null })}
              />
              <p className="m-0 mt-3 text-xs text-muted-foreground">
                Sample calls. Connected to a workspace, every call the agent makes in a session is listed here.
              </p>
            </>
          )}
        </div>
      </div>
    </section>
  );
}
