// One agent: what it is, its sessions and its grants.
import { whenShown } from "./lazy";
import { NOW, ago, days, warn } from "./kit";
import type { AgentProfile } from "@locksmith/control-plane-client";
import { Fragment, useState } from "react";
import type { Db } from "./state";
import { Badge } from "@locksmith-hq/ui/badge";
import { LiveDot } from "@locksmith-hq/ui/live-dot";
import { KindIcon } from "@locksmith-hq/ui/kind-icon";
import { KIND as SESSION_KIND, sessionEnd } from "./Sessions";
import { ArrowRight, KeyRound, Search } from "lucide-react";
import type { Secret } from "./data";
import { write } from "./live";
import { plural } from "./time";
import { Button } from "@locksmith-hq/ui/button";
import { EmptyState } from "@locksmith-hq/ui/empty-state";
import { InputGroup, InputGroupAddon, InputGroupInput } from "@locksmith-hq/ui/input-group";
import { ToggleGroup, ToggleGroupItem } from "@locksmith-hq/ui/toggle-group";
import { cn } from "cn";
import { RowActions } from "@locksmith-hq/ui/row-actions";
import { ConfirmDialog } from "@locksmith-hq/ui/confirm-dialog";

export const AgentKey = whenShown(() => import("./NewAgent").then((m) => m.AgentKey));
export const AgentLimits = whenShown(() => import("./AgentLimits").then((m) => m.AgentLimits), null);
export const AgentMcpAccessSection = whenShown(
  () => import("./pages/mcp-access").then((m) => m.AgentMcpAccessSection),
  null,
);
export const GiveAccess = whenShown(() => import("./GiveAccess").then((m) => m.GiveAccess), null);

export const until = (ts: number | null) =>
  ts === null
    ? "no expiry"
    : ts - NOW < 86400
      ? `expires in ${Math.ceil((ts - NOW) / 3600)}h`
      : `expires in ${days(Math.ceil((ts - NOW) / 86400))}`;

/** Everything known about an agent, as label and value rows of the Agents page's details. */
/** The label-and-value grid of an agent's facts in its side panel. */
export const FACTS =
  "m-0 grid grid-cols-[104px_minmax(0,1fr)] gap-x-3.5 gap-y-1.5 sm:grid-cols-[130px_minmax(0,1fr)] text-[13px] [&>dd]:m-0 [&>dd]:wrap-anywhere [&>dt]:text-muted-foreground";

/**
 * An agent's facts in its side panel, in two parts: what it is (`about`: its kind, sign-in and client) and where and when
 * it was seen (`activity`: its connection, addresses and calls), so the long technical lines sit apart from the summary.
 */
export function AgentProfileFacts({ p, part }: { p: AgentProfile; part: "about" | "activity" }) {
  const at = (iso: string | null) => (iso ? ago(Math.floor(Date.parse(iso) / 1000)) : null);
  const all: [string, React.ReactNode][] = [
    [
      "Type",
      p.type === "person"
        ? `A user's agent: it acts with ${p.person?.email ?? "their"} access`
        : "Agent identity: it has only the grants given to it",
    ],
    [
      "Signs in with",
      {
        oauth: "Sign-in from its MCP client",
        enrollment_secret: "An access key",
        workload_identity: "A workload identity",
      }[p.credential],
    ],
    [
      "Client",
      p.product ? [p.mcp?.title ?? p.product, p.mcp?.version && `v${p.mcp.version}`].filter(Boolean).join(" ") : null,
    ],
    ["MCP client", p.mcp?.name ? <span className="mono">{p.mcp.name}</span> : null],
    ["Protocol", p.mcp?.protocol_version ? <span className="mono">{p.mcp.protocol_version}</span> : null],
    ["Features", p.mcp?.capabilities.length ? p.mcp.capabilities.join(", ") : null],
    [
      "Registered as",
      p.registration
        ? [p.registration.name, p.registration.software_id, p.registration.software_version].filter(Boolean).join(" · ")
        : null,
    ],
    ["Returns to", p.registration?.returns_to ?? null],
  ];
  const seen: [string, React.ReactNode][] = [
    [
      "Connected",
      p.connected ? [at(p.connected.at), p.connected.timezone, p.connected.location].filter(Boolean).join(" · ") : null,
    ],
    ["From browser", p.connected?.user_agent ? <span className="mono">{p.connected.user_agent}</span> : null],
    ["From address", p.connected?.ip ? <span className="mono">{p.connected.ip}</span> : null],
    ["First seen", at(p.usage.first_seen_at)],
    ["Last seen", at(p.usage.last_seen_at) ?? "Not yet"],
    ["Calls", p.usage.calls.toLocaleString()],
    [
      "Last address",
      (p.usage.last_ip ?? p.mcp?.ip) ? <span className="mono">{p.usage.last_ip ?? p.mcp?.ip}</span> : null,
    ],
    [
      "Last User-Agent",
      (p.usage.last_user_agent ?? p.mcp?.user_agent) ? (
        <span className="mono">{p.usage.last_user_agent ?? p.mcp?.user_agent}</span>
      ) : null,
    ],
  ];
  const rows = part === "about" ? all : seen;
  return (
    <>
      {rows
        .filter(([, v]) => v !== null && v !== undefined && v !== "")
        .map(([k, v]) => (
          <Fragment key={k}>
            <dt>{k}</dt>
            <dd>{v}</dd>
          </Fragment>
        ))}
    </>
  );
}

/**
 * The agent's sessions of the last day in its side panel, live first, each linking to the session page with what the
 * agent did in it.
 */
export function AgentSessions({ db, agent }: { db: Db; agent: string }) {
  const ss = db.sessions
    .filter((s) => s.agent === agent)
    .sort((x, y) => Number(y.state === "active") - Number(x.state === "active") || y.started - x.started);
  return (
    <section aria-labelledby="agent-sessions" className="grid gap-3 border-t border-border p-4 text-[13px]">
      <header className="grid gap-0.5">
        <h3 id="agent-sessions" className="m-0 flex items-center gap-2 text-[14px] font-semibold">
          Sessions
          <Badge variant="secondary">{ss.length}</Badge>
        </h3>
        <p className="m-0 text-muted-foreground">
          {ss.length === 0 ? "No session in the last day." : "The last day. Open one to see each call it made."}
        </p>
      </header>
      {ss.length > 0 && (
        <ul
          className="m-0 grid max-h-[240px] list-none grid-cols-[minmax(0,1fr)] gap-1 overflow-y-auto p-0"
          aria-label={`Sessions of ${agent}`}
        >
          {ss.map((s) => (
            <li key={s.id}>
              <a
                href={`#/access/sessions/${encodeURIComponent(s.id)}`}
                className="flex items-center gap-2 rounded-[10px] border border-border px-3 py-2 text-foreground no-underline hover:bg-accent"
              >
                {s.state === "active" && <LiveDot label="Live" className="shrink-0" />}
                {!s.project && s.kind ? (
                  <KindIcon kind={s.kind} className="size-3.5 shrink-0 text-muted-foreground" />
                ) : null}
                <span className="min-w-0 flex-1 truncate">
                  {s.project
                    ? `${s.secrets.join(", ")} in ${s.project} / ${s.env}`
                    : (SESSION_KIND[s.kind ?? ""] ?? s.kind ?? s.secrets.join(", "))}
                </span>
                <span className="shrink-0 text-muted-foreground">
                  {s.state === "active" ? `started ${ago(s.started)}` : `${s.state} ${ago(sessionEnd(s))}`}
                </span>
                <ArrowRight className="size-3.5 shrink-0 text-muted-foreground" aria-hidden="true" />
              </a>
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}

type AccessFilter = "all" | "soon" | "none";
const ACCESS_FILTERS: [AccessFilter, string][] = [
  ["all", "All"],
  ["soon", "Expiring soon"],
  ["none", "No expiry"],
];

/**
 * What an agent can use, in its side panel: search, a quick filter by expiry, and the secrets grouped by project and
 * environment under sticky headers, in a list that scrolls on its own. Each row says when access ends and when the
 * secret was last used; its menu revokes access (after a confirmation) or opens the Grants page filtered to the agent.
 */
export function AgentGrants({ db, agent }: { db: Db; agent: string }) {
  const [q, setQ] = useState("");
  const [filter, setFilter] = useState<AccessFilter>("all");
  const [revoking, setRevoking] = useState<Secret | null>(null);
  const expiresOf = (s: Secret) => s.grants.find((g) => g.agent === agent)?.expires ?? null;
  const soon = (s: Secret) => {
    const e = expiresOf(s);
    return e !== null && e - NOW < 86400;
  };
  const gs = db.secrets.filter((s) => s.grants.some((g) => g.agent === agent));
  const count: Record<AccessFilter, number> = {
    all: gs.length,
    soon: gs.filter(soon).length,
    none: gs.filter((s) => expiresOf(s) === null).length,
  };
  const needle = q.trim().toLowerCase();
  const found = gs
    .filter((s) => (filter === "soon" ? soon(s) : filter === "none" ? expiresOf(s) === null : true))
    .filter((s) => !needle || `${s.name} ${s.project} ${s.env}`.toLowerCase().includes(needle))
    .sort((x, y) => `${x.project}/${x.env}/${x.name}`.localeCompare(`${y.project}/${y.env}/${y.name}`));
  const groups = new Map<string, Secret[]>();
  for (const s of found)
    groups.set(`${s.project}\u0000${s.env}`, [...(groups.get(`${s.project}\u0000${s.env}`) ?? []), s]);
  const grantsHref = `#/access/grants/${encodeURIComponent(agent)}`;
  const revoke = (s: Secret) =>
    write(
      (r) => r.revoke(s.id, agent),
      () => {
        db.setSecrets((ss) =>
          ss.map((x) => (x.id === s.id ? { ...x, grants: x.grants.filter((g) => g.agent !== agent) } : x)),
        );
        db.say(`${agent} can no longer use ${s.name} in ${s.project}/${s.env}`);
      },
      warn,
    );
  return (
    <section aria-labelledby="agent-access" className="grid gap-3 border-t border-border p-4 text-[13px]">
      <header className="flex items-center justify-between gap-3">
        <div className="grid gap-0.5">
          <h3 id="agent-access" className="m-0 flex items-center gap-2 text-[14px] font-semibold">
            Secret access
            <Badge variant="secondary">{gs.length}</Badge>
          </h3>
          <p className="m-0 text-muted-foreground">
            {gs.length === 0
              ? "No secrets yet."
              : `Through Locksmith, across ${plural(new Set(gs.map((s) => s.project)).size, "project")}. It never sees a value.`}
          </p>
        </div>
        <Button asChild variant="outline" size="sm">
          <a href={grantsHref}>Manage</a>
        </Button>
      </header>
      {gs.length === 0 ? (
        <EmptyState kind="first-use" title="This agent can't use any secret yet">
          Open a secret in Secrets, or go to <a href={grantsHref}>Grants</a>, and give this agent access.
        </EmptyState>
      ) : (
        <>
          <div className="grid gap-2">
            <InputGroup>
              <InputGroupAddon>
                <Search />
              </InputGroupAddon>
              <InputGroupInput
                type="search"
                aria-label="Search this agent's secrets"
                placeholder="Search secrets, projects or environments"
                value={q}
                onChange={(e) => setQ(e.target.value)}
              />
            </InputGroup>
            <ToggleGroup type="single" value={filter} aria-label="Filter by expiry" className="justify-self-start">
              {ACCESS_FILTERS.map(([k, label]) => (
                <ToggleGroupItem key={k} size="sm" value={k} onClick={() => setFilter(k)} disabled={count[k] === 0}>
                  {label}
                  <span className="n">{count[k]}</span>
                </ToggleGroupItem>
              ))}
            </ToggleGroup>
          </div>
          {found.length === 0 ? (
            <p className="m-0 rounded-[10px] border border-dashed border-border p-4 text-center text-muted-foreground">
              Nothing matches{needle ? ` "${q.trim()}"` : ""}.{" "}
              <Button
                variant="link"
                size="sm"
                type="button"
                className="h-auto p-0"
                onClick={() => {
                  setQ("");
                  setFilter("all");
                }}
              >
                Clear search
              </Button>
            </p>
          ) : (
            <div className="max-h-[360px] overflow-y-auto rounded-[12px] border border-border bg-card">
              {[...groups].map(([key, ss]) => {
                const [project, env] = key.split("\u0000");
                return (
                  <div key={key} role="group" aria-label={`${project} / ${env}`}>
                    <div className="sticky top-0 z-[1] flex items-center justify-between border-b border-border bg-muted px-3 py-1.5 text-[12px] font-medium text-muted-foreground">
                      <span>
                        <span className="text-foreground">{project}</span> / {env}
                      </span>
                      <span>{ss.length}</span>
                    </div>
                    <ul className="m-0 list-none p-0">
                      {ss.map((s) => {
                        const e = expiresOf(s);
                        return (
                          <li
                            key={s.id}
                            className="flex items-center gap-3 border-b border-border px-3 py-2 last:border-b-0 hover:bg-accent/50"
                          >
                            <KeyRound className="size-4 shrink-0 text-muted-foreground" aria-hidden />
                            <span className="grid min-w-0 flex-1 gap-0.5">
                              <span className="mono truncate text-[13px]" title={s.name}>
                                {s.name}
                              </span>
                              <span className="small text-muted-foreground">
                                {s.lastUsed === null ? "Not used yet" : `Used ${ago(s.lastUsed)}`}
                              </span>
                            </span>
                            <span
                              className={cn(
                                "small shrink-0 whitespace-nowrap",
                                soon(s) ? "text-(--warning-text)" : "text-muted-foreground",
                              )}
                            >
                              {until(e)}
                            </span>
                            <RowActions
                              name={s.name}
                              actions={[
                                {
                                  label: "Open in Grants",
                                  run: () => (location.hash = grantsHref),
                                },
                                {
                                  label: "Revoke access",
                                  run: () => setRevoking(s),
                                  danger: true,
                                },
                              ]}
                            />
                          </li>
                        );
                      })}
                    </ul>
                  </div>
                );
              })}
            </div>
          )}
        </>
      )}
      <ConfirmDialog
        danger
        open={revoking !== null}
        onClose={() => setRevoking(null)}
        onConfirm={() => (revoking ? revoke(revoking) : undefined)}
        title={revoking ? `Stop ${agent} from using ${revoking.name}?` : ""}
        confirmLabel="Revoke access"
      >
        {revoking
          ? `${agent} is refused from its next call that needs ${revoking.name} in ${revoking.project}/${revoking.env}. The secret itself is not changed.`
          : ""}
      </ConfirmDialog>
    </section>
  );
}
