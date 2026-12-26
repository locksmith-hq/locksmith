import { Fragment, useMemo, useState } from "react";
import { shortWhen } from "./time";
import type { ReactNode } from "react";
import { ArrowRight, Search } from "lucide-react";
import { Button } from "@locksmith-hq/ui/button";
import { Card } from "@locksmith-hq/ui/card";
import { ConfirmDialog } from "@locksmith-hq/ui/confirm-dialog";
import { EmptyState } from "@locksmith-hq/ui/empty-state";
import { Facts } from "@locksmith-hq/ui/facts";
import { FilterBar, type FilterValue } from "@locksmith-hq/ui/filter-bar";
import { InputGroup, InputGroupAddon, InputGroupInput } from "@locksmith-hq/ui/input-group";
import { LeaseTimer } from "@locksmith-hq/ui/lease-timer";
import { LiveDot } from "@locksmith-hq/ui/live-dot";
import { SessionCard } from "@locksmith-hq/ui/session-card";
import { AgentLogo, agentLabel, agentLogoFor } from "@locksmith-hq/ui/agent-logo";
import { LiveStrip } from "@locksmith-hq/ui/live-strip";
import { Badge } from "@locksmith-hq/ui/badge";
import { blockOf } from "./AgentBlock";
import { AGENT_TYPE, AgentName, agentTitle } from "./agentName";
import type { Agent, Session } from "./data";
import * as seed from "./data";
import { Head, Icon, ScopeNote, SectionHead, agentLogoOf, ago, plural } from "./kit";
import { can } from "./permissions";
import { useScope } from "./scope";

/** What a session reported by the gateway is for, in words. */
export const KIND: Record<string, string> = {
  http: "HTTP relay",
  git: "Git",
  aws: "AWS credentials",
  gcp: "Google Cloud credentials",
  pg: "Postgres relay",
  ssh: "SSH",
  mcp: "Agent MCP",
};

/** How an agent authenticated for a session, in words. */
export const CREDENTIAL: Record<string, string> = {
  secret: "Agent secret",
  oauth: "OAuth",
  workload: "Workload identity",
  platform: "Agent platform",
  public_key: "Public key",
};

/** The kinds of use a session made, in words. */
const kindsOf = (s: Session): string[] => (s.kinds ?? (s.kind ? [s.kind] : [])).map((k) => KIND[k] ?? k);

/** A token lives 15 minutes (`ls_agent_token::DEFAULT_TTL`). */
const TOKEN_MS = 15 * 60_000;

/** The clock today, the date and clock for another day, in the zone the viewer chose. */
const clock = (ts: number) => shortWhen(ts);

export interface SessionsDb {
  sessions: Session[];
  agents: Agent[];
  paused: boolean;
  revoke: (ids: string[]) => void;
  pause: () => void;
  resume: () => void;
}

/** One session with what is known about its agent. */
interface Row {
  s: Session;
  agent: Agent | undefined;
  live: boolean;
  /** Live, or held by a block: it can still be revoked. */
  open: boolean;
  type: "person" | "agent_identity";
  product: string;
  logo: string | null;
  /** What it uses: the secret and its project, or the kind of use. */
  uses: string;
}

const TYPE_LABEL = AGENT_TYPE;

/** The Agents page with this agent's panel open: block, unblock and everything else about it are there. */
const agentHref = (name: string) => `#/access/agents/${encodeURIComponent(name)}`;

/** Whose agent it is, for the Person filter: the person's email, or "Agent identity" for one nobody signed in as. */
export function personOf(a: Agent | undefined): string {
  const p = a?.profile;
  if (p?.person) return p.person.email ?? "Unknown user";
  return p?.type === "person" || (!p && a?.icon === "s_claude") ? "Unknown user" : "Agent identity";
}

function rowOf(s: Session, agents: Agent[], inProject: boolean): Row {
  const agent = agents.find((a) => a.name === s.agent);
  const p = agent?.profile;
  const where = s.project ? (inProject ? s.env : `${s.project} / ${s.env}`) : kindsOf(s).join(", ");
  return {
    s,
    agent,
    live: s.state === "active",
    open: seed.isOpen(s),
    type: p?.type ?? (agent?.icon === "s_claude" ? "person" : "agent_identity"),
    product: p?.product ?? "",
    logo: p?.logo ?? agentLogoFor(p?.product, s.agent) ?? agentLogoOf(agent),
    uses: where,
  };
}

function matches(r: Row, q: string, f: FilterValue): boolean {
  const pick = (k: string, v: string) => !f[k]?.length || f[k]!.includes(v);
  if (!pick("person", personOf(r.agent))) return false;
  if (!pick("status", r.live ? "Live" : r.open ? "Blocked" : "Ended")) return false;
  if (!pick("type", TYPE_LABEL[r.type])) return false;
  if (!pick("client", r.product || "Unknown")) return false;
  const uses = kindsOf(r.s);
  if (f.use?.length && !(uses.length ? uses : ["Sample"]).some((u) => f.use!.includes(u))) return false;
  if (!q) return true;
  const hay = [r.s.agent, r.s.id, r.product, r.uses, ...r.s.secrets, r.agent?.profile?.person?.email ?? ""]
    .join(" ")
    .toLowerCase();
  return hay.includes(q.toLowerCase());
}

/**
 * The Sessions page: every agent session on one screen, as the landing page shows it. A list of sessions (live first,
 * then the ones that ended in the last day) with filters, and the selected session's details beside it.
 */
/**
 * Whether a session belongs in the project scope: one that uses a secret of that project, or one with no project at
 * all (the agent MCP endpoint), which the API cannot tie to a project, so it shows in every scope rather than none.
 */
export const inProjectScope = (s: { project: string }, project: string | undefined) =>
  !project || !s.project || s.project === project;

/** Only the sessions of the project in scope (ScopeContext, see `inProjectScope`) are listed. */
export function Sessions({ db: whole }: { db: SessionsDb }) {
  const { project } = useScope();
  const db = useMemo(
    () => (project ? { ...whole, sessions: whole.sessions.filter((s) => inProjectScope(s, project)) } : whole),
    [whole, project],
  );
  const [asking, setAsking] = useState<"revoke" | "pause" | null>(null);
  const [q, setQ] = useState("");
  const [filters, setFilters] = useState<FilterValue>({});
  const [picked, setPicked] = useState<string | null>(null);

  const rows = useMemo(() => db.sessions.map((s) => rowOf(s, db.agents, !!project)), [db.sessions, db.agents, project]);
  const empty = rows.length === 0;
  const live = rows.filter((r) => r.open).sort((a, b) => a.s.expires - b.s.expires);
  const held = live.filter((r) => !r.live).length;
  const working = [
    ...new Map(
      live.filter((r) => r.live).map((r) => [r.s.agent, { name: r.s.agent, logo: r.logo ?? undefined }]),
    ).values(),
  ];
  const latest = live.filter((r) => r.live && r.s.lastSeen).sort((a, b) => b.s.lastSeen! - a.s.lastSeen!)[0];
  const ended = rows.filter((r) => !r.open).sort((a, b) => (b.s.endedAt ?? b.s.expires) - (a.s.endedAt ?? a.s.expires));
  const shownLive = live.filter((r) => matches(r, q, filters));
  const shownEnded = ended.filter((r) => matches(r, q, filters));
  const shown = [...shownLive, ...shownEnded];
  const selected = shown.find((r) => r.s.id === picked) ?? shown[0];

  // An agent that signs in again and again has several live sessions: the list shows its newest, and the rest on a click.
  const [opened, setOpened] = useState<Set<string>>(new Set());
  const byAgent = (list: Row[]) => {
    const by = new Map<string, Row[]>();
    for (const r of [...list].sort((a, b) => b.s.expires - a.s.expires))
      by.set(r.s.agent, [...(by.get(r.s.agent) ?? []), r]);
    return [...by.values()].sort((a, b) => a[0]!.s.expires - b[0]!.s.expires) as [Row, ...Row[]][];
  };
  const options = (f: (r: Row) => string) => [...new Set(rows.map(f))].sort();
  const card = (r: Row) => (
    <li key={r.s.id}>
      <SessionCard
        logo={r.logo}
        agentType={r.type}
        // The list is narrow: the name alone on the first line, whose agent and where it works on the second. The
        // client and its version are in the panel beside it.
        name={<span title={agentTitle(r.s.agent, r.agent)}>{agentLabel(r.s.agent).name}</span>}
        detail={[r.agent?.profile?.person?.email, r.uses].filter(Boolean).join(" · ")}
        tags={r.s.kinds?.length ? r.s.kinds : r.s.kind ? [r.s.kind] : r.s.secrets.slice(0, 3)}
        state={r.live ? "live" : r.s.state === "revoked" ? "revoked" : "expired"}
        aside={
          r.live ? (
            <span className="inline-flex items-center gap-1.5 text-muted-foreground" title="Token expires in">
              <LeaseTimer expiresAt={r.s.expires * 1000} total={TOKEN_MS} label={`${r.s.agent} token`} />
            </span>
          ) : r.s.state === "blocked" ? (
            "Blocked"
          ) : (
            `${capital(r.s.state)} ${clock(r.s.endedAt ?? r.s.expires)}`
          )
        }
        selected={selected?.s.id === r.s.id}
        onClick={() => setPicked(r.s.id)}
      />
    </li>
  );

  return (
    <section>
      <Head
        title="Sessions"
        tools={
          empty ? null : (
            <FilterBar
              // The bar unmounts while the list is empty (another project in scope): it comes back showing the picks still applied.
              defaultValue={filters}
              onChange={setFilters}
              filters={[
                // The API gives a member only the sessions of their own agents.
                ...(can("agents.view")
                  ? [{ key: "person", label: "User", options: options((r) => personOf(r.agent)) }]
                  : []),
                { key: "status", label: "Status", options: ["Live", "Blocked", "Ended"] },
                { key: "type", label: "Agent", options: [TYPE_LABEL.person, TYPE_LABEL.agent_identity] },
                { key: "client", label: "Client", options: options((r) => r.product || "Unknown") },
                {
                  key: "use",
                  label: "Use",
                  options: [...new Set(rows.flatMap((r) => (kindsOf(r.s).length ? kindsOf(r.s) : ["Sample"])))].sort(),
                },
              ]}
            >
              <InputGroup className="h-8 w-64">
                <InputGroupAddon>
                  <Search />
                </InputGroupAddon>
                <InputGroupInput
                  aria-label="Search sessions"
                  placeholder="Agent, client, project or user"
                  value={q}
                  onChange={(e) => setQ(e.target.value)}
                />
              </InputGroup>
            </FilterBar>
          )
        }
      >
        {/* With no session there is nothing to revoke or filter: the empty state carries the one next step. */}
        {empty ? null : (
          <Button
            variant="ghost"
            className="text-(--destructive-text)"
            type="button"
            disabled={!live.length}
            onClick={() => setAsking("revoke")}
          >
            Revoke all
          </Button>
        )}
      </Head>
      <ConfirmDialog
        danger
        open={asking === "revoke"}
        onClose={() => setAsking(null)}
        onConfirm={() => db.revoke(live.map((r) => r.s.id))}
        title={`Revoke ${plural(live.length, "session")}?`}
        confirmLabel="Revoke all"
      >
        Each agent loses its current token within 10 seconds. Agents keep their sign-in and grants, so one that calls
        again opens a new session. To keep one out, block the agent; to stop all of them, pause agents.
      </ConfirmDialog>
      <ConfirmDialog
        danger
        open={asking === "pause"}
        onClose={() => setAsking(null)}
        onConfirm={db.pause}
        title="Pause every agent?"
        confirmLabel="Pause agents"
      >
        Within 10 seconds every agent in this workspace is refused, including new ones and live database sessions, until
        you resume. Unlocking and exporting your own secrets is not affected.
      </ConfirmDialog>

      <ScopeNote what="sessions" />
      {!empty && (
        <LiveStrip
          className="mb-5"
          agents={working}
          last={latest && `${latest.s.agent} made a call ${ago(latest.s.lastSeen ?? null)}`}
          paused={db.paused}
          onPausedChange={(paused) => (paused ? setAsking("pause") : db.resume())}
        />
      )}
      {empty ? (
        <EmptyState
          kind="first-use"
          title={db.paused ? "Agents are paused" : "No sessions yet"}
          action={
            db.paused ? (
              <Button type="button" onClick={db.resume}>
                <Icon name="unlock" />
                Resume agents
              </Button>
            ) : (
              <Button asChild>
                <a href="#/mcp">Connect an AI tool</a>
              </Button>
            )
          }
        >
          {db.paused
            ? "Every agent is refused until you resume."
            : "Connect a coding tool or chat app. It opens a session when it signs in or asks for a secret it has access to."}
        </EmptyState>
      ) : (
        <div className="grid items-start gap-5 min-[960px]:grid-cols-[minmax(340px,460px)_minmax(0,1fr)]">
          <div className="min-w-0">
            <SectionHead inset>
              <h2>Sessions</h2>
              <span className="n">
                {live.length - held} live{held > 0 && ` · ${held} blocked`}
                {ended.length > 0 && ` · ${ended.length} ended`}
              </span>
            </SectionHead>
            {shown.length === 0 ? (
              <EmptyState kind="no-results" size="compact" title="No session matches">
                Clear the filters or the search to see every session.
              </EmptyState>
            ) : (
              <>
                <ul className="m-0 grid list-none gap-1 p-0" aria-label="Live sessions">
                  {byAgent(shownLive).map(([first, ...more]) =>
                    more.length === 0 || opened.has(first.s.agent) ? (
                      [first, ...more].map(card)
                    ) : (
                      <Fragment key={first.s.id}>
                        {card(first)}
                        <li>
                          <Button
                            variant="ghost"
                            size="sm"
                            type="button"
                            className="w-full justify-start text-muted-foreground"
                            onClick={() => setOpened((o) => new Set(o).add(first.s.agent))}
                          >
                            {`${plural(more.length, "more session")} of ${first.s.agent}`}
                          </Button>
                        </li>
                      </Fragment>
                    ),
                  )}
                </ul>
                {shownLive.length === 0 && (
                  <p className="m-0 px-3.5 py-3 text-[13px] text-muted-foreground">
                    {db.paused ? "Agents are paused: no live sessions." : "No live session matches."}
                  </p>
                )}
                {shownEnded.length > 0 && (
                  <>
                    <p className="m-0 mt-4 px-3.5 pb-1 text-xs text-muted-foreground">Recently ended</p>
                    <ul className="m-0 grid list-none gap-1 p-0" aria-label="Recently ended sessions">
                      {shownEnded.map(card)}
                    </ul>
                  </>
                )}
              </>
            )}
          </div>
          {selected && <Detail r={selected} onRevoke={() => db.revoke([selected.s.id])} />}
        </div>
      )}
    </section>
  );
}

/** "revoked" -> "Revoked", for a session state shown as a value. */
export const capital = (w: string) => w.charAt(0).toUpperCase() + w.slice(1);

function Detail({ r, onRevoke }: { r: Row; onRevoke: () => void }) {
  const [asking, setAsking] = useState(false);
  const p = r.agent?.profile;
  const block = blockOf(r.agent);
  const s = r.s;
  const items: { label: string; value: ReactNode }[] = [];
  const add = (label: string, value: ReactNode) => {
    if (value !== null && value !== undefined && value !== "") items.push({ label, value });
  };
  add(
    "Agent",
    r.type === "person"
      ? p?.person?.email
        ? `${p.person.email}'s agent`
        : "A user's agent"
      : p?.credential === "workload_identity"
        ? "Agent identity, signs in with a workload identity"
        : "Agent identity, signs in with an access key",
  );
  add(
    "Client",
    p?.mcp ? [p.mcp.title ?? p.product, p.mcp.version && `v${p.mcp.version}`].filter(Boolean).join(" ") : p?.product,
  );
  add("MCP client", p?.mcp?.name && <span className="mono">{p.mcp.name}</span>);
  add("Protocol", p?.mcp?.protocol_version && <span className="mono">{p.mcp.protocol_version}</span>);
  add("Features", p?.mcp?.capabilities.length ? <span className="mono">{p.mcp.capabilities.join(", ")}</span> : null);
  add("Uses", s.project ? `${s.secrets.join(", ")} in ${s.project} / ${s.env}` : r.uses);
  add("Started", `${clock(s.started)}, ${ago(s.started)}`);
  add("Last call", s.lastSeen ? ago(s.lastSeen) : null);
  add("Calls", s.calls !== undefined ? s.calls.toLocaleString() : null);
  add(
    r.live ? "Token expires" : r.open ? "Agent" : "Ended",
    r.live
      ? clock(s.expires)
      : s.state === "blocked"
        ? "Blocked for now"
        : `${capital(s.state)} ${clock(s.endedAt ?? s.expires)}`,
  );
  add("Address", s.ip && <span className="mono">{s.ip}</span>);
  add("User-Agent", s.userAgent && <span className="mono wrap-anywhere">{s.userAgent}</span>);
  add(
    "Connected from",
    p?.connected
      ? [
          p.connected.timezone,
          p.connected.location,
          p.registration?.returns_to && `returns to ${p.registration.returns_to}`,
        ]
          .filter(Boolean)
          .join(" · ")
      : null,
  );
  add("Session", <span className="mono">{s.id}</span>);

  return (
    <Card variant="panel" className="min-w-0 p-5" aria-label={`Session of ${s.agent}`}>
      {/* The actions sit on their own row under the name, so they never squeeze it: the name is what the panel is about. */}
      <div className="mb-4 flex flex-wrap items-start gap-3">
        <AgentLogo logo={r.logo} type={r.type} size={40} />
        <div className="min-w-0 flex-1">
          <h2 className="m-0 flex min-w-0 items-center gap-2 text-lg font-semibold">
            <a
              href={agentHref(s.agent)}
              className="min-w-0 truncate text-foreground no-underline hover:underline"
              title={`Open ${agentTitle(s.agent, r.agent)}`}
            >
              <AgentName name={s.agent} agent={r.agent} />
            </a>
            {r.live && <LiveDot label="Live" className="shrink-0" />}
            {block && (
              <Badge variant="destructive" className="shrink-0">
                Blocked
              </Badge>
            )}
          </h2>
          <p className="m-0 text-[13px] text-muted-foreground">
            {[r.product, TYPE_LABEL[r.type], agentLabel(s.agent).via && `via ${agentLabel(s.agent).via}`]
              .filter(Boolean)
              .join(" · ")}
          </p>
        </div>
        <div className="flex basis-full flex-wrap gap-2 min-[480px]:pl-[52px]">
          {r.open && (
            <Button
              variant="outline"
              size="sm"
              className="text-(--destructive-text)"
              type="button"
              title="Stops this session's token within 10 seconds. The agent keeps its sign-in."
              onClick={() => setAsking(true)}
            >
              Revoke session
            </Button>
          )}
          {r.agent && (
            <Button variant="outline" size="sm" asChild>
              <a href={agentHref(s.agent)}>Open agent</a>
            </Button>
          )}
          <Button size="sm" asChild>
            <a href={`#/access/sessions/${encodeURIComponent(s.id)}`}>
              View actions
              <ArrowRight />
            </a>
          </Button>
        </div>
      </div>
      <ConfirmDialog
        danger
        open={asking}
        onClose={() => setAsking(false)}
        onConfirm={onRevoke}
        title="Revoke this session?"
        confirmLabel="Revoke session"
      >
        The agent loses this token within 10 seconds. It keeps its sign-in and grants, so if it calls again it opens a
        new session. To keep it out, block the agent.
      </ConfirmDialog>
      <Facts items={items} />
      {!seed.live.on || p ? null : (
        <p className="m-0 mt-3 text-xs text-muted-foreground">
          Nothing more is known about this agent yet. Its client and address appear after its next sign-in.
        </p>
      )}
    </Card>
  );
}
