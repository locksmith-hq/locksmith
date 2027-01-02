// Agent Gateway > Grants: who may use which secret, across the workspace. Agents: one row per agent grant, with
// search, filters, a kebab per row and bulk changes for the rows ticked; reads and changes the console's one copy of
// secrets (Console.tsx), so the agent panel and the Secrets pages agree at once. Users: keys and environments given
// to a user (PK-1 to PK-7), which add to their project role and reach every agent they connected.
import {
  agentScopeGrants,
  personGrants,
  projects,
  type Agent,
  type AgentScopeGrant,
  type Grant,
  type PersonGrant,
  type Secret,
} from "./data";
import { AGENT_TYPE, agentHref } from "./agentName";
import { domainOf, secretsOf, useBindings } from "./pages/bindings-data";
import { useScope } from "./scope";
import { useMemo, useState } from "react";
import { FilterBar, type FilterValue } from "@locksmith-hq/ui/filter-bar";
import { ChangeExpiry, DEFAULT_EXPIRY, EXPIRY, PeopleGrants, ScopeGrants, ends, expiryOf, where } from "./PeopleGrants";
import { personOf } from "./Sessions";
import { AgentLogo, agentLabel } from "@locksmith-hq/ui/agent-logo";
import { send } from "./live";
import { Head, Icon, NOW, agentLogoOf, ago, plural, warn } from "./kit";
import { DataTable, type DataTableRow } from "@locksmith-hq/ui/data-table";
import { part } from "./page-key";
import { Badge } from "@locksmith-hq/ui/badge";
import { RowActions } from "@locksmith-hq/ui/row-actions";
import { Button } from "@locksmith-hq/ui/button";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@locksmith-hq/ui/tabs";
import { Alert, AlertDescription } from "@locksmith-hq/ui/alert";
import { InputGroup, InputGroupAddon, InputGroupInput } from "@locksmith-hq/ui/input-group";
import { Search } from "lucide-react";
import { ActionBar } from "@locksmith-hq/ui/action-bar";
import { EmptyState } from "@locksmith-hq/ui/empty-state";
import { ConfirmDialog } from "@locksmith-hq/ui/confirm-dialog";
import { GiveAccess } from "./GiveAccess";

export interface GrantsDb {
  secrets: Secret[];
  agents: Agent[];
  paused: boolean;
  setSecrets: React.Dispatch<React.SetStateAction<Secret[]>>;
  say: (note: string) => void;
}

/** One grant with the secret it is on and what is known about its agent. */
export interface Row {
  id: string;
  s: Secret;
  g: Grant;
  agent: Agent | undefined;
  person: string;
  type: (typeof AGENT_TYPE)[keyof typeof AGENT_TYPE];
  expiry: "No expiry" | "Ends within a day" | "Has an end date" | "Expired";
  access: "Relay" | "Delegated credentials";
}

/** The agent the page opens filtered to: `#/access/grants/<agent>`, from an agent's side panel. */
function agentFromHash(): string | null {
  try {
    const a = decodeURIComponent(location.hash.split("/")[3] ?? "");
    // `~users` (or the older `~people`) opens the Users tab; it names no agent.
    return a && !a.startsWith("~") ? a : null;
  } catch {
    return null;
  }
}

/**
 * `project`: the project in the header's scope. Only its grants are listed, given and filtered, and rows name the
 * environment alone; without one, every project's.
 */
export function Grants({ db: whole }: { db: GrantsDb }) {
  const [bindings] = useBindings();
  const hostsOf = (secretId: string) => [
    ...new Set(bindings.filter((b) => secretsOf(b).includes(secretId)).map((b) => domainOf(b).label)),
  ];
  const { project } = useScope();
  const db = useMemo(
    () => (project ? { ...whole, secrets: whole.secrets.filter((s) => s.project === project) } : whole),
    [whole, project],
  );
  const place = (p: string, env: string) => (project ? env : `${p} / ${env}`);
  const [q, setQ] = useState("");
  const [start] = useState((): FilterValue => {
    const a = agentFromHash();
    return a ? { agent: [a] } : {};
  });
  const [filters, setFilters] = useState<FilterValue>(start);
  const [picked, setPicked] = useState<string[]>([]);
  // The grants a dialog acts on: one row's from its menu, or every ticked one from the action bar.
  const [revoking, setRevoking] = useState<Row[]>([]);
  const [changing, setChanging] = useState<Row[]>([]);
  const [pick, setPick] = useState(DEFAULT_EXPIRY);
  const [giving, setGiving] = useState(false);
  const [tab, setTab] = useState<"agents" | "people">(() =>
    /^#\/access\/grants\/~(users|people)/.test(location.hash) ? "people" : "agents",
  );
  const [people, setPeopleState] = useState<PersonGrant[]>(() => [...personGrants]);
  const [scopes, setScopesState] = useState<AgentScopeGrant[]>(() => [...agentScopeGrants]);
  const setScopes = (f: (rows: AgentScopeGrant[]) => AgentScopeGrant[]) =>
    setScopesState((rows) => {
      const next = f(rows);
      agentScopeGrants.splice(0, agentScopeGrants.length, ...next);
      return next;
    });
  /** Keeps the page's rows and the console's copy (other pages, the next visit) the same. */
  const setPeople = (f: (rows: PersonGrant[]) => PersonGrant[]) =>
    setPeopleState((rows) => {
      const next = f(rows);
      personGrants.splice(0, personGrants.length, ...next);
      return next;
    });

  const all = useMemo<Row[]>(
    () =>
      db.secrets.flatMap((s) =>
        s.grants.map((g): Row => {
          const agent = db.agents.find((a) => a.name === g.agent);
          return {
            id: `${s.id}|${g.agent}`,
            s,
            g,
            agent,
            person: personOf(agent),
            type: agent?.profile?.type === "person" ? AGENT_TYPE.person : AGENT_TYPE.agent_identity,
            expiry: expiryOf(g.expires),
            access: g.mode === "delegate" ? "Delegated credentials" : "Relay",
          };
        }),
      ),
    [db.secrets, db.agents],
  );
  const options = (f: (r: Row) => string) => [...new Set(all.map(f))].sort();
  const needle = q.trim().toLowerCase();
  const shown = all.filter((r) => {
    const ok = (k: string, v: string) => !filters[k]?.length || filters[k]!.includes(v);
    return (
      ok("person", r.person) &&
      ok("agent", r.g.agent) &&
      ok("type", r.type) &&
      ok("project", r.s.project) &&
      ok("env", r.s.env) &&
      ok("secret", r.s.name) &&
      ok("expiry", r.expiry) &&
      ok("access", r.access) &&
      (!needle ||
        [r.g.agent, agentLabel(r.g.agent).name, r.person, r.s.name, r.s.project, r.s.env]
          .join(" ")
          .toLowerCase()
          .includes(needle))
    );
  });
  const byId = new Map(all.map((r) => [r.id, r]));
  const ticked = picked.flatMap((id) => byId.get(id) ?? []);

  /** Revoke these grants. Each one that the API refused stays, and the error says how many. */
  const revoke = async (rows: Row[]) => {
    const done = await Promise.allSettled(rows.map((r) => send((w) => w.revoke(r.s.id, r.g.agent))));
    const gone = new Set(rows.filter((_, i) => done[i]!.status === "fulfilled").map((r) => r.id));
    db.setSecrets((ss) => ss.map((s) => ({ ...s, grants: s.grants.filter((g) => !gone.has(`${s.id}|${g.agent}`)) })));
    setPicked((p) => p.filter((id) => !gone.has(id)));
    if (gone.size)
      db.say(
        rows.length === 1
          ? `Revoked ${rows[0]!.g.agent} on ${where(rows[0]!)}`
          : `Revoked ${plural(gone.size, "grant")}`,
      );
    if (gone.size < rows.length) throw new Error(`${plural(rows.length - gone.size, "grant")} could not be revoked`);
  };
  /** Give these grants a new end, counted from now. */
  const change = async (rows: Row[], secs: number | null) => {
    const expires = secs === null ? null : NOW + secs;
    const done = await Promise.allSettled(rows.map((r) => send((w) => w.regrant(r.s.id, r.g.agent, expires))));
    const moved = new Set(rows.filter((_, i) => done[i]!.status === "fulfilled").map((r) => r.id));
    db.setSecrets((ss) =>
      ss.map((s) => ({
        ...s,
        grants: s.grants.map((g) => (moved.has(`${s.id}|${g.agent}`) ? { ...g, expires, given: NOW } : g)),
      })),
    );
    const label = secs === null ? "until someone revokes it" : `for ${EXPIRY.find(([, v]) => v === secs)?.[0]}`;
    if (moved.size)
      db.say(
        rows.length === 1
          ? `${rows[0]!.g.agent} can use ${rows[0]!.s.name} ${label}`
          : `${plural(moved.size, "grant")} now last ${label}`,
      );
    if (moved.size < rows.length) throw new Error(`${plural(rows.length - moved.size, "grant")} could not be changed`);
  };

  const rows: DataTableRow[] = shown.map((r) => {
    const label = agentLabel(r.g.agent);
    const p = r.agent?.profile;
    return {
      id: r.id,
      agent: (
        <a href={agentHref(r.g.agent)} className="flex min-w-0 items-center gap-2.5 text-foreground no-underline">
          <AgentLogo logo={agentLogoOf(r.agent)} name={r.g.agent} type={p?.type ?? "agent_identity"} size={28} />
          <span className="grid min-w-0 gap-0.5">
            <span className="truncate font-semibold" title={r.g.agent}>
              {label.name}
            </span>
            <span className="small truncate text-muted-foreground">{r.person}</span>
          </span>
        </a>
      ),
      secret: (
        <span className="grid min-w-0 gap-0.5">
          <a
            className="mono strong truncate"
            href={`#/secrets/${part(r.s.project)}/secrets/${part(r.s.env)}`}
            title={r.s.name}
          >
            {r.s.name}
          </a>
          <span className="small flex items-center gap-1.5 text-muted-foreground">
            {place(r.s.project, r.s.env)}
            {projects.find((x) => x.id === r.s.project)?.prod.includes(r.s.env) && (
              <Badge className="tag-prod">Production</Badge>
            )}
          </span>
        </span>
      ),
      // Where the gateway sends this key: the hosts of its bindings. None: the gateway sends it nowhere yet.
      host: (() => {
        const hosts = hostsOf(r.s.id);
        return hosts.length === 0 ? (
          <span className="small text-muted-foreground">Not bound yet</span>
        ) : (
          <span className="mono small truncate" title={hosts.join(", ")}>
            {hosts.length === 1 ? hosts[0] : `${hosts[0]} +${hosts.length - 1}`}
          </span>
        );
      })(),
      access: <Badge variant="secondary">{r.access}</Badge>,
      given: <span className="text-muted-foreground">{r.g.given ? ago(r.g.given) : "Unknown"}</span>,
      expires: (
        <span
          className={
            r.expiry === "No expiry" || r.expiry === "Ends within a day" || r.expiry === "Expired"
              ? "text-(--warning-text)"
              : "text-muted-foreground"
          }
        >
          {ends(r.g.expires)}
        </span>
      ),
      actions: (
        <RowActions
          name={`${label.name} on ${where(r)}`}
          actions={[
            {
              label: "Change expiry",
              run: () => {
                setPick(DEFAULT_EXPIRY);
                setChanging([r]);
              },
            },
            { label: "Open agent", run: () => (location.hash = agentHref(r.g.agent)) },
            {
              label: "Open secret",
              run: () => (location.hash = `#/secrets/${part(r.s.project)}/secrets/${part(r.s.env)}`),
            },
            { label: "Revoke", run: () => setRevoking([r]), danger: true },
          ]}
        />
      ),
    };
  });
  const rowOf = (row: DataTableRow) => byId.get(row.id);
  const anyGiven = all.some((r) => r.g.given);

  return (
    <section>
      <Head title="Grants">
        <Button type="button" onClick={() => setGiving(true)}>
          <Icon name="plus" />
          Give access
        </Button>
      </Head>
      <Tabs value={tab} onValueChange={(v) => setTab(v as typeof tab)}>
        <TabsList variant="line" aria-label="Grants">
          <TabsTrigger value="agents">
            Agents{" "}
            <span className="n">{all.length + scopes.filter((g) => !project || g.project === project).length}</span>
          </TabsTrigger>
          <TabsTrigger value="people">
            Users <span className="n">{people.length}</span>
          </TabsTrigger>
        </TabsList>
        <TabsContent value={tab} className="mt-4">
          {tab === "people" ? (
            <PeopleGrants
              rows={project ? people.filter((g) => g.project === project) : people}
              setRows={setPeople}
              db={db}
              place={place}
              onGive={() => setGiving(true)}
            />
          ) : (
            <>
              {db.paused && (
                <Alert className="mb-4">
                  <AlertDescription>
                    Agents are paused. Grants stay in place, but no agent can use them until you resume.{" "}
                    <a href="#/access/settings">Open settings</a>
                  </AlertDescription>
                </Alert>
              )}
              <FilterBar
                collapsed
                className="mb-4"
                defaultValue={start}
                onChange={(v) => {
                  setFilters(v);
                  setPicked([]);
                }}
                filters={[
                  { key: "person", label: "User", options: options((r) => r.person) },
                  { key: "agent", label: "Agent", options: options((r) => r.g.agent) },
                  { key: "type", label: "Agent type", options: [AGENT_TYPE.person, AGENT_TYPE.agent_identity] },
                  ...(project ? [] : [{ key: "project", label: "Project", options: options((r) => r.s.project) }]),
                  { key: "env", label: "Environment", options: options((r) => r.s.env) },
                  { key: "secret", label: "Secret", options: options((r) => r.s.name) },
                  {
                    key: "expiry",
                    label: "Expiry",
                    options: ["No expiry", "Ends within a day", "Has an end date", "Expired"],
                  },
                  { key: "access", label: "Access", options: ["Relay", "Delegated credentials"] },
                ]}
              >
                <InputGroup className="h-8 w-full sm:w-64">
                  <InputGroupAddon>
                    <Search />
                  </InputGroupAddon>
                  <InputGroupInput
                    type="search"
                    aria-label="Search grants"
                    placeholder="Agent, user, secret or project"
                    value={q}
                    onChange={(e) => {
                      setQ(e.target.value);
                      setPicked([]);
                    }}
                  />
                </InputGroup>
              </FilterBar>
              <ActionBar count={ticked.length} noun="grants" onClear={() => setPicked([])} className="mb-3">
                <Button
                  variant="outline"
                  size="sm"
                  type="button"
                  onClick={() => {
                    setPick(DEFAULT_EXPIRY);
                    setChanging(ticked);
                  }}
                >
                  Change expiry
                </Button>
                <Button variant="destructive" size="sm" type="button" onClick={() => setRevoking(ticked)}>
                  Revoke
                </Button>
              </ActionBar>
              <ScopeGrants
                rows={project ? scopes.filter((g) => g.project === project) : scopes}
                setRows={setScopes}
                db={db}
              />
              {all.length === 0 && scopes.length > 0 ? null : all.length === 0 ? (
                <EmptyState
                  kind="first-use"
                  title="No agent has a grant yet"
                  action={
                    db.agents.length > 0 && (
                      <Button type="button" onClick={() => setGiving(true)}>
                        Give access
                      </Button>
                    )
                  }
                >
                  A user's agent can use what its user may use, through the user's projects. Give an agent identity
                  access to the secrets it needs here.
                </EmptyState>
              ) : (
                <div className="table-wrap">
                  <DataTable
                    selectable
                    selected={picked}
                    onSelectionChange={setPicked}
                    rowLabel={(row) => {
                      const r = rowOf(row);
                      return r ? `${agentLabel(r.g.agent).name} on ${where(r)}` : row.id;
                    }}
                    defaultSort={{ key: "expires", dir: "asc" }}
                    columns={[
                      { key: "agent", label: "Agent", sortable: true, sortBy: (row) => rowOf(row)?.g.agent },
                      {
                        key: "secret",
                        label: "Secret",
                        sortable: true,
                        sortBy: (row) => {
                          const r = rowOf(row);
                          return r && `${r.s.project}/${r.s.env}/${r.s.name}`;
                        },
                      },
                      { key: "host", label: "Sent to" },
                      { key: "access", label: "How" },
                      // Older grants carry no date: with none dated, a column of "Unknown" says nothing.
                      ...(anyGiven
                        ? [
                            {
                              key: "given",
                              label: "Given",
                              sortable: true,
                              sortBy: (row: DataTableRow) => rowOf(row)?.g.given ?? 0,
                            },
                          ]
                        : []),
                      {
                        key: "expires",
                        label: "Expires",
                        sortable: true,
                        sortBy: (row) => rowOf(row)?.g.expires ?? Number.MAX_SAFE_INTEGER,
                      },
                      { key: "actions", label: "", num: true },
                    ]}
                    rows={rows}
                    empty={
                      <EmptyState kind="no-results" size="compact" title="No grant matches">
                        Clear the filters or the search to see every grant.
                      </EmptyState>
                    }
                  />
                </div>
              )}
            </>
          )}
        </TabsContent>
      </Tabs>

      <ConfirmDialog
        danger
        open={revoking.length > 0}
        onClose={() => setRevoking([])}
        onConfirm={() => revoke(revoking).catch((e: Error) => warn(e.message))}
        title={
          revoking.length === 1
            ? `Revoke ${agentLabel(revoking[0]!.g.agent).name} on ${revoking[0]!.s.name}?`
            : `Revoke ${plural(revoking.length, "grant")}?`
        }
        confirmLabel="Revoke"
      >
        {revoking.length === 1
          ? `The agent can no longer use ${where(revoking[0]!)} through Locksmith, from its next call. You can give it again later.`
          : "Each agent loses access to these secrets from its next call. You can give access again later."}
      </ConfirmDialog>

      <ChangeExpiry
        rows={changing}
        pick={pick}
        setPick={setPick}
        onClose={() => setChanging([])}
        onSave={(secs) => change(changing, secs)}
      />
      <GiveAccess
        open={giving}
        onClose={() => setGiving(false)}
        db={db}
        start={tab === "people" ? "person" : "agent"}
        onGiven={({ people: given, scopes: added }) => {
          if (given.length) {
            const ids = new Set(given.map((g) => g.id));
            setPeople((rows) => [...rows.filter((r) => !ids.has(r.id)), ...given]);
          }
          if (added.length) {
            const ids = new Set(added.map((g) => g.id));
            setScopes((rows) => [...rows.filter((r) => !ids.has(r.id)), ...added]);
          }
          // Only users were given to: show them.
          if (given.length && !added.length && !db.secrets.some((s) => s.grants.length)) setTab("people");
        }}
      />
    </section>
  );
}
