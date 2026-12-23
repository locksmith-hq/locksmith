// Agent Gateway > Grants: who may use which secret, across the workspace. Agents: one row per agent grant, with
// search, filters, a kebab per row and bulk changes for the rows ticked; reads and changes the console's one copy of
// secrets (Console.tsx), so the agent panel and the Secrets pages agree at once. Users: keys and environments given
// to a user (PK-1 to PK-7), which add to their project role and reach every agent they connected.
import { DocsLink } from "./docs";
import { part } from "./page-key";
import { AGENT_TYPE } from "./agentName";
import { useEffect, useMemo, useRef, useState } from "react";
import { Bot, FolderOpen, KeyRound, Layers, Search, ShieldCheck, User, X } from "lucide-react";
import { ActionBar } from "@locksmith-hq/ui/action-bar";
import { AgentLogo, agentLabel } from "@locksmith-hq/ui/agent-logo";
import { Alert, AlertDescription, AlertTitle } from "@locksmith-hq/ui/alert";
import { PictureAvatar } from "@locksmith-hq/ui/avatar-upload";
import { Badge } from "@locksmith-hq/ui/badge";
import { Button } from "@locksmith-hq/ui/button";
import { Command, CommandEmpty, CommandGroup, CommandInput, CommandItem, CommandList } from "@locksmith-hq/ui/command";
import { ConfirmDialog } from "@locksmith-hq/ui/confirm-dialog";
import { DataTable, type DataTableRow } from "@locksmith-hq/ui/data-table";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@locksmith-hq/ui/dialog";
import { EmptyState } from "@locksmith-hq/ui/empty-state";
import { FilterBar, type FilterValue } from "@locksmith-hq/ui/filter-bar";
import {
  Field,
  FieldContent,
  FieldDescription,
  FieldError,
  FieldLabel,
  FieldLegend,
  FieldSet,
  FieldTitle,
} from "@locksmith-hq/ui/field";
import { Input } from "@locksmith-hq/ui/input";
import { InputGroup, InputGroupAddon, InputGroupInput } from "@locksmith-hq/ui/input-group";
import { Item, ItemActions } from "@locksmith-hq/ui/item";
import { Label } from "@locksmith-hq/ui/label";
import { RadioGroup, RadioGroupItem } from "@locksmith-hq/ui/radio-group";
import { RowActions } from "@locksmith-hq/ui/row-actions";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@locksmith-hq/ui/tabs";
import { ToggleGroup, ToggleGroupItem } from "@locksmith-hq/ui/toggle-group";
import { Dropdown, Option } from "../Dropdown";
import { FormSteps } from "./FormSteps";
import { Modal, ModalDescription, ModalTitle } from "./Modal";
import {
  agentScopeGrants,
  members,
  personGrants,
  projects,
  type Agent,
  type AgentScopeGrant,
  type Grant,
  type PersonGrant,
  type Secret,
} from "./data";
import { domainOf, secretsOf, useBindings } from "./pages/bindings-data";
import { DAY, HOUR, Head, Icon, agentLogoOf, NOW, When, ago, inTime, plural, warn } from "./kit";
import { send } from "./live";
import { personOf } from "./Sessions";
import { useScope } from "./scope";

/** How long a grant lasts, as offered when giving or changing one. */
const EXPIRY: [label: string, secs: number | null][] = [
  ["1 hour", HOUR],
  ["8 hours", 8 * HOUR],
  ["1 day", DAY],
  ["7 days", 7 * DAY],
  ["30 days", 30 * DAY],
  ["No expiry", null],
];
const DEFAULT_EXPIRY = 3; // 7 days
/** How long a key given to a user lasts (PK-7): until removed by default. */
const PERSON_EXPIRY: [label: string, secs: number | null][] = [
  ["Until removed", null],
  ["1 day", DAY],
  ["7 days", 7 * DAY],
  ["30 days", 30 * DAY],
  ["90 days", 90 * DAY],
];

export interface GrantsDb {
  secrets: Secret[];
  agents: Agent[];
  paused: boolean;
  setSecrets: React.Dispatch<React.SetStateAction<Secret[]>>;
  say: (note: string) => void;
}

/** One grant with the secret it is on and what is known about its agent. */
interface Row {
  id: string;
  s: Secret;
  g: Grant;
  agent: Agent | undefined;
  person: string;
  type: (typeof AGENT_TYPE)[keyof typeof AGENT_TYPE];
  expiry: "No expiry" | "Ends within a day" | "Has an end date" | "Expired";
  access: "Relay" | "Delegated credentials";
}

const expiryOf = (e: number | null): Row["expiry"] =>
  e === null ? "No expiry" : e <= NOW ? "Expired" : e - NOW <= DAY ? "Ends within a day" : "Has an end date";
const ends = (e: number | null) => (e === null ? "No expiry" : e <= NOW ? "Expired" : inTime(e));
const where = (r: Row) => `${r.s.name} in ${r.s.project}/${r.s.env}`;
const agentHref = (name: string) => `#/access/agents/${encodeURIComponent(name)}`;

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
          ? `The agent can no longer use ${where(revoking[0]!)} through the gateway, from its next call. You can give it again later.`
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

function ChangeExpiry({
  rows,
  pick,
  setPick,
  onClose,
  onSave,
}: {
  rows: Row[];
  pick: number;
  setPick: (i: number) => void;
  onClose: () => void;
  onSave: (secs: number | null) => Promise<void>;
}) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const one = rows.length === 1 ? rows[0]! : null;
  return (
    <Dialog
      open={rows.length > 0}
      onOpenChange={(o) => {
        if (!o && !busy) {
          setError(null);
          onClose();
        }
      }}
    >
      <DialogContent>
        <form
          className="grid gap-4"
          onSubmit={(e) => {
            e.preventDefault();
            setBusy(true);
            setError(null);
            onSave(EXPIRY[pick]?.[1] ?? null)
              .then(onClose, (err: Error) => setError(err.message))
              .finally(() => setBusy(false));
          }}
        >
          <DialogHeader
            icon={
              one && (
                <AgentLogo
                  logo={agentLogoOf(one.agent)}
                  name={one.g.agent}
                  type={one.agent?.profile?.type ?? "agent_identity"}
                />
              )
            }
            iconTone="plain"
          >
            <DialogTitle>
              {one
                ? `Change expiry of ${agentLabel(one.g.agent).name} on ${one.s.name}`
                : `Change expiry of ${plural(rows.length, "grant")}`}
            </DialogTitle>
            <DialogDescription>
              {one ? `Now: ${ends(one.g.expires)}.` : "Every selected grant gets the same end."} The new end is counted
              from now.
            </DialogDescription>
          </DialogHeader>
          <Label className="grid gap-1.5">
            Lasts for
            <Dropdown value={pick} onChange={(v) => setPick(Number(v))} aria-label="Lasts for" className="w-full">
              {EXPIRY.map(([l], i) => (
                <Option key={l} value={i}>
                  {l}
                </Option>
              ))}
            </Dropdown>
          </Label>
          {error && (
            <Alert variant="destructive">
              <AlertDescription>{error}</AlertDescription>
            </Alert>
          )}
          <DialogFooter>
            <Button variant="outline" type="button" onClick={onClose} disabled={busy}>
              Cancel
            </Button>
            <Button type="submit" disabled={busy}>
              Save
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}

/** Whole environments and projects given to agents: they include secrets added later. Revoked from each row's menu. */
function ScopeGrants({
  rows: all,
  setRows,
  db,
}: {
  rows: AgentScopeGrant[];
  setRows: (f: (rows: AgentScopeGrant[]) => AgentScopeGrant[]) => void;
  db: GrantsDb;
}) {
  const [revoking, setRevoking] = useState<AgentScopeGrant | null>(null);
  if (all.length === 0) return null;
  const what = (g: AgentScopeGrant) =>
    g.env ? `every secret in ${g.project}/${g.env}` : `every secret in ${g.project}`;
  const revoke = (g: AgentScopeGrant) =>
    send((w) => w.revokeScope(g.id)).then(() => {
      setRows((rows) => rows.filter((r) => r.id !== g.id));
      db.say(`${agentLabel(g.agent).name} no longer has ${what(g)}`);
    });
  const rows: DataTableRow[] = all.map((g) => {
    const agent = db.agents.find((a) => a.name === g.agent);
    const p = agent?.profile;
    return {
      id: g.id,
      agent: (
        <a href={agentHref(g.agent)} className="flex min-w-0 items-center gap-2.5 text-foreground no-underline">
          <AgentLogo logo={agentLogoOf(agent)} name={g.agent} type={p?.type ?? "agent_identity"} size={28} />
          <span className="truncate font-semibold" title={g.agent}>
            {agentLabel(g.agent).name}
          </span>
        </a>
      ),
      target: (
        <span className="grid min-w-0 gap-0.5">
          <a className="strong truncate" href={secretsHref(g.project, g.env)}>
            {g.env ? `All secrets in ${g.env}` : "All secrets in every environment"}
          </a>
          <span className="small flex items-center gap-1.5 text-muted-foreground">
            {g.project} · new secrets included
            {(g.env
              ? isProduction(g.project, g.env)
              : (projects.find((x) => x.id === g.project)?.prod.length ?? 0) > 0) && (
              <Badge className="tag-prod">Production</Badge>
            )}
          </span>
        </span>
      ),
      restricted: <span className="text-muted-foreground">{g.includesRestricted ? "Included" : "Left out"}</span>,
      given: (
        <span className="text-muted-foreground">
          <When at={g.given} />
        </span>
      ),
      expires: (
        <span
          className={g.expires !== null && g.expires <= NOW + DAY ? "text-(--warning-text)" : "text-muted-foreground"}
        >
          {ends(g.expires)}
        </span>
      ),
      actions: (
        <RowActions
          name={`${agentLabel(g.agent).name} on ${what(g)}`}
          actions={[
            { label: "Open agent", run: () => (location.hash = agentHref(g.agent)) },
            { label: "Open secrets", run: () => (location.hash = secretsHref(g.project, g.env)) },
            { label: "Revoke", run: () => setRevoking(g), danger: true },
          ]}
        />
      ),
    };
  });
  return (
    <div className="mb-6 grid gap-2">
      <h2 className="text-base font-semibold">Whole environments and projects</h2>
      <div className="table-wrap">
        <DataTable
          columns={[
            { key: "agent", label: "Agent" },
            { key: "target", label: "Access to" },
            { key: "restricted", label: "Restricted secrets" },
            { key: "given", label: "Given" },
            { key: "expires", label: "Expires" },
            { key: "actions", label: "", num: true },
          ]}
          rows={rows}
        />
      </div>
      <ConfirmDialog
        danger
        open={revoking !== null}
        onClose={() => setRevoking(null)}
        onConfirm={() => (revoking ? revoke(revoking).catch((e: Error) => warn(e.message)) : undefined)}
        title={revoking ? `Revoke ${agentLabel(revoking.agent).name} on ${what(revoking)}?` : ""}
        confirmLabel="Revoke"
      >
        {revoking &&
          `The agent can no longer use ${what(revoking)} through the gateway, from its next call. Keys given to it one by one stay.`}
      </ConfirmDialog>
    </div>
  );
}

/** A member's display name: their name when the console knows it, else their email. */
const personName = (email: string) => members.find((m) => m.email === email)?.name || email;
/** The agents a person connected, which follow what the person may use (GP-2). */
const agentsOf = (agents: Agent[], email: string) =>
  agents.filter((a) => a.profile?.type === "person" && personOf(a) === email);
const isProduction = (project: string, env: string | null) =>
  env !== null && (projects.find((x) => x.id === project)?.prod.includes(env) ?? false);
/** Where a grant's secrets are listed: the environment's page, or the project's first environment. */
const secretsHref = (project: string, env: string | null) =>
  `#/secrets/${part(project)}/secrets/${part(env ?? projects.find((p) => p.id === project)?.envs[0] ?? "")}`;

/** What a person's grant is on, in words. */
function targetOf(g: Pick<PersonGrant, "secret" | "project" | "env">, secrets: Secret[]) {
  const s = g.secret ? secrets.find((x) => x.id === g.secret) : null;
  return g.secret
    ? `${s?.name ?? "A removed secret"} in ${g.project}/${g.env}`
    : g.env
      ? `every secret in ${g.project}/${g.env}`
      : `every secret in ${g.project}`;
}

/** Keys and environments given to people: one row each, renewed, changed or removed from its menu. */
function PeopleGrants({
  rows: all,
  setRows,
  db,
  place,
  onGive,
}: {
  rows: PersonGrant[];
  setRows: (f: (rows: PersonGrant[]) => PersonGrant[]) => void;
  db: GrantsDb;
  /** Where a grant is: "project / env", or the environment alone inside one project. */
  place: (project: string, env: string) => string;
  onGive: () => void;
}) {
  const [q, setQ] = useState("");
  const [removing, setRemoving] = useState<PersonGrant | null>(null);
  const [renewing, setRenewing] = useState<PersonGrant | null>(null);
  const [pick, setPick] = useState(0);
  const needle = q.trim().toLowerCase();
  const shown = all.filter(
    (g) =>
      !needle ||
      [g.who, personName(g.who), g.project, g.env, targetOf(g, db.secrets)].join(" ").toLowerCase().includes(needle),
  );
  const replace = (g: PersonGrant) => setRows((rows) => rows.map((r) => (r.id === g.id ? g : r)));
  const change = (g: PersonGrant, c: { expires?: number | null; canWrite?: boolean }) =>
    send((w) => w.changeAccess(g.id, c)).then((done) => {
      replace(done ?? { ...g, ...c, given: "expires" in c ? NOW : g.given });
      db.say(
        c.canWrite === undefined
          ? `${personName(g.who)} keeps ${targetOf(g, db.secrets)} ${c.expires ? inTime(c.expires) : "until removed"}`
          : `${personName(g.who)} can now ${c.canWrite ? "use and change" : "use"} ${targetOf(g, db.secrets)}`,
      );
    });
  const remove = (g: PersonGrant) =>
    send((w) => w.removeAccess(g.id)).then(() => {
      setRows((rows) => rows.filter((r) => r.id !== g.id));
      db.say(`${personName(g.who)} and their agents no longer have ${targetOf(g, db.secrets)}`);
    });

  const rows: DataTableRow[] = shown.map((g) => {
    const s = g.secret ? db.secrets.find((x) => x.id === g.secret) : null;
    const agents = g.group ? [] : agentsOf(db.agents, g.who);
    return {
      id: g.id,
      who: (
        <span className="grid min-w-0 gap-0.5">
          <span className="truncate font-semibold">{g.group ? `Group ${g.who}` : personName(g.who)}</span>
          <span className="small truncate text-muted-foreground">
            {g.group
              ? "Every member and their agents"
              : `${g.who} · ${agents.length ? `${plural(agents.length, "agent")} follow` : "no agent connected yet"}`}
          </span>
        </span>
      ),
      secret: (
        <span className="grid min-w-0 gap-0.5">
          <a className="mono strong truncate" href={secretsHref(g.project, g.env)}>
            {g.secret ? (s?.name ?? "A removed secret") : "All secrets"}
          </a>
          <span className="small flex items-center gap-1.5 text-muted-foreground">
            {place(g.project, g.env ?? "every environment")}
            {isProduction(g.project, g.env) && <Badge className="tag-prod">Production</Badge>}
            {s?.restricted && <Badge variant="outline">Restricted</Badge>}
          </span>
        </span>
      ),
      can: <Badge variant="secondary">{g.canWrite ? "Use and change" : "Use"}</Badge>,
      given: (
        <span className="text-muted-foreground">
          <When at={g.given} />
        </span>
      ),
      expires: (
        <span className={g.expires !== null && g.expires <= NOW ? "text-(--warning-text)" : "text-muted-foreground"}>
          {g.expires === null ? "Until removed" : g.expires <= NOW ? "Expired" : inTime(g.expires)}
        </span>
      ),
      actions: (
        <RowActions
          name={`${personName(g.who)} on ${targetOf(g, db.secrets)}`}
          actions={[
            ...(g.canManage
              ? [
                  {
                    label: "Renew",
                    run: () => {
                      setPick(0);
                      setRenewing(g);
                    },
                  },
                  {
                    label: g.canWrite ? "Allow use only" : "Allow use and change",
                    run: () => void change(g, { canWrite: !g.canWrite }).catch((e: Error) => warn(e.message)),
                  },
                ]
              : []),
            { label: "Open secrets", run: () => (location.hash = secretsHref(g.project, g.env)) },
            { label: "Remove", run: () => setRemoving(g), danger: true },
          ]}
        />
      ),
    };
  });

  return (
    <>
      {all.length === 0 ? (
        <EmptyState
          kind="first-use"
          title="No key is given to a user yet"
          action={
            <Button type="button" onClick={onGive}>
              Give access
            </Button>
          }
        >
          A project role gives a user its secrets. Give keys, whole environments or whole projects to someone outside
          the project, or to a restricted secret, here. Their agents follow at once.
        </EmptyState>
      ) : (
        <>
          <InputGroup className="mb-4 h-8 w-64">
            <InputGroupAddon>
              <Search />
            </InputGroupAddon>
            <InputGroupInput
              type="search"
              aria-label="Search users' grants"
              placeholder="User, secret or project"
              value={q}
              onChange={(e) => setQ(e.target.value)}
            />
          </InputGroup>
          <div className="table-wrap">
            <DataTable
              defaultSort={{ key: "given", dir: "desc" }}
              columns={[
                { key: "who", label: "User", sortable: true, sortBy: (row) => all.find((g) => g.id === row.id)?.who },
                { key: "secret", label: "Access to" },
                { key: "can", label: "Can" },
                {
                  key: "given",
                  label: "Given",
                  sortable: true,
                  sortBy: (row) => all.find((g) => g.id === row.id)?.given,
                },
                { key: "expires", label: "Expires" },
                { key: "actions", label: "", num: true },
              ]}
              rows={rows}
              empty={
                <EmptyState kind="no-results" size="compact" title="No grant matches">
                  Clear the search to see every grant.
                </EmptyState>
              }
            />
          </div>
        </>
      )}
      <ConfirmDialog
        danger
        open={removing !== null}
        onClose={() => setRemoving(null)}
        onConfirm={() => (removing ? remove(removing).catch((e: Error) => warn(e.message)) : undefined)}
        title={removing ? `Remove ${personName(removing.who)}'s access?` : ""}
        confirmLabel="Remove"
      >
        {removing &&
          `${personName(removing.who)} and their agents lose ${targetOf(removing, db.secrets)}, from the agents' next call. Their project role, if any, stays.`}
      </ConfirmDialog>
      <Dialog open={renewing !== null} onOpenChange={(o) => !o && setRenewing(null)}>
        <DialogContent>
          <form
            className="grid gap-4"
            onSubmit={(e) => {
              e.preventDefault();
              const g = renewing;
              if (!g) return;
              const secs = PERSON_EXPIRY[pick]?.[1] ?? null;
              change(g, { expires: secs === null ? null : NOW + secs }).then(
                () => setRenewing(null),
                (err: Error) => warn(err.message),
              );
            }}
          >
            <DialogHeader
              icon={
                renewing && (
                  <PictureAvatar
                    name={personName(renewing.who)}
                    src={members.find((m) => m.email === renewing.who)?.avatar}
                  />
                )
              }
              iconTone="plain"
            >
              <DialogTitle>{renewing ? `Renew ${personName(renewing.who)}'s access` : "Renew"}</DialogTitle>
              <DialogDescription>
                {renewing && `${targetOf(renewing, db.secrets)}. The new end is counted from now.`}
              </DialogDescription>
            </DialogHeader>
            <Label className="grid gap-1.5">
              Lasts for
              <Dropdown value={pick} onChange={(v) => setPick(Number(v))} aria-label="Lasts for" className="w-full">
                {PERSON_EXPIRY.map(([l], i) => (
                  <Option key={l} value={i}>
                    {l}
                  </Option>
                ))}
              </Dropdown>
            </Label>
            <DialogFooter>
              <Button variant="outline" type="button" onClick={() => setRenewing(null)}>
                Cancel
              </Button>
              <Button type="submit">Save</Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>
    </>
  );
}

/** Who Give access can choose: a workspace user, or an agent. */
interface Recipient {
  value: string;
  kind: "user" | "agent";
  /** The member's email, or the agent's name. */
  id: string;
  title: string;
  sub: string;
  /** A user's picture; without one their initials show. */
  avatar?: string;
  agent?: Agent;
}

/** A user or an agent as one row: its picture, name, a line under it and what kind it is. */
function RecipientRow({ r }: { r: Recipient }) {
  const p = r.agent?.profile;
  return (
    <>
      {r.kind === "user" ? (
        <PictureAvatar name={r.title} src={r.avatar} />
      ) : (
        <AgentLogo logo={agentLogoOf(r.agent)} name={r.id} type={p?.type ?? "agent_identity"} size={32} />
      )}
      <span className="grid min-w-0 flex-1 gap-0.5">
        <span className="truncate font-semibold text-foreground">{r.title}</span>
        <span className="small truncate font-normal text-muted-foreground">{r.sub}</span>
      </span>
      <TypeBadge kind={r.kind} />
    </>
  );
}

/** Whether a row is a user or an agent, so the two never look alike in one list. */
function TypeBadge({ kind }: { kind: "user" | "agent" }) {
  return kind === "user" ? (
    <Badge variant="secondary">
      <User />
      User
    </Badge>
  ) : (
    <Badge data-by="agent">
      <Bot />
      Agent
    </Badge>
  );
}

/** A picked user, agent or target as one row, with a way to take it out again. */
export function Picked({
  children,
  onRemove,
  label,
}: {
  children: React.ReactNode;
  onRemove: () => void;
  label: string;
}) {
  return (
    <Item variant="outline" size="sm" className="flex-nowrap gap-3 px-3 py-2">
      {children}
      <ItemActions>
        <Button type="button" variant="ghost" size="icon-sm" onClick={onRemove} aria-label={label}>
          <X />
        </Button>
      </ItemActions>
    </Item>
  );
}

/** What a grant can cover: one key, every secret of one environment, or every secret of a whole project. */
export interface Target {
  /** `key:<secret id>`, `env:<project>/<env>` or `project:<project>`. */
  value: string;
  project: string;
  env: string | null;
  secret: Secret | null;
}

/** A target from its value, or null when it names nothing the console knows. */
export function targetFrom(value: string, secrets: Secret[]): Target | null {
  if (value.startsWith("key:")) {
    const s = secrets.find((x) => x.id === value.slice(4));
    return s ? { value, project: s.project, env: s.env, secret: s } : null;
  }
  if (value.startsWith("env:")) {
    const [project, ...rest] = value.slice(4).split("/");
    const env = rest.join("/");
    return projects.some((p) => p.id === project && p.envs.includes(env))
      ? { value, project: project!, env, secret: null }
      : null;
  }
  const project = value.slice("project:".length);
  return projects.some((p) => p.id === project) ? { value, project, env: null, secret: null } : null;
}

/** A target in words, for the summary: "STRIPE_KEY in api/production", "all secrets in production of api". */
export function describe(t: Target) {
  if (t.secret) return `${t.secret.name} in ${t.project}/${t.env}`;
  if (t.env) return `all secrets in ${t.env} of ${t.project}`;
  return `all secrets in ${t.project}`;
}

/** Whether a target reaches a production environment (a whole project does when it has one). */
const touchesProduction = (t: Target) =>
  t.env ? isProduction(t.project, t.env) : (projects.find((p) => p.id === t.project)?.prod.length ?? 0) > 0;

/** The key, environment or project a grant would cover, as one row: icon, name and where it lives. */
export function TargetRow({ t }: { t: Target }) {
  const prod = touchesProduction(t);
  return (
    <>
      <span className="flex size-8 shrink-0 items-center justify-center rounded-md bg-muted text-muted-foreground">
        {t.secret ? (
          <KeyRound className="size-4" />
        ) : t.env ? (
          <Layers className="size-4" />
        ) : (
          <FolderOpen className="size-4" />
        )}
      </span>
      <span className="grid min-w-0 flex-1 gap-0.5">
        <span className={`truncate font-semibold text-foreground ${t.secret ? "mono" : ""}`}>
          {t.secret ? t.secret.name : t.env ? `All secrets in ${t.env}` : "All secrets in every environment"}
        </span>
        <span className="small truncate font-normal text-muted-foreground">
          {t.secret
            ? `${t.project} / ${t.env}`
            : t.env
              ? `${t.project} · new secrets included`
              : `${t.project} · new environments and secrets included`}
        </span>
      </span>
      {prod && <Badge className="tag-prod">Production</Badge>}
    </>
  );
}

/** Search that matches only when every typed word is in the row's words (the default fuzzy match is too loose here). */
export const everyWord = (value: string, search: string, keywords?: string[]) => {
  const hay = `${value} ${(keywords ?? []).join(" ")}`.toLowerCase();
  return search
    .toLowerCase()
    .split(/\s+/)
    .filter(Boolean)
    .every((w) => hay.includes(w))
    ? 1
    : 0;
};

/** How long what is given lasts. A user's access defaults to until removed, an agent's to 7 days. */
export const LASTS: [label: string, secs: number | null][] = [
  ["1 hour", HOUR],
  ["1 day", DAY],
  ["7 days", 7 * DAY],
  ["30 days", 30 * DAY],
  ["90 days", 90 * DAY],
  ["Until removed", null],
];
export const LASTS_AGENT = 2;
const LASTS_USER = 5;

/** "Lea Park", "Lea Park and Sam Ito", "3 users". */
function namesOr(names: string[], noun: string) {
  if (names.length === 1) return names[0]!;
  if (names.length === 2) return `${names[0]} and ${names[1]}`;
  return plural(names.length, noun);
}

/** "a, b and c". */
const listed = (parts: string[]) =>
  parts.length <= 1 ? (parts[0] ?? "") : `${parts.slice(0, -1).join(", ")} and ${parts[parts.length - 1]}`;

/** What one Give access will do, in one sentence, before anything is given. */
function summary(
  users: string[],
  agents: string[],
  targets: Target[],
  canWrite: boolean,
): { line: string; grants: number; later: boolean; production: boolean } {
  // Names while they are few and of one kind; counts once users and agents are mixed.
  const mixed = users.length > 0 && agents.length > 0;
  const part = (names: string[], noun: string) =>
    names.length === 0 ? "" : mixed && names.length > 1 ? plural(names.length, noun) : namesOr(names, noun);
  const who = listed(
    [
      part(users.map(personName), "user"),
      part(
        agents.map((a) => agentLabel(a).name),
        "agent",
      ),
    ].filter(Boolean),
  );
  const keys = targets.filter((t) => t.secret);
  const scopes = targets.filter((t) => !t.secret);
  const what =
    targets.length <= 3
      ? listed(targets.map(describe))
      : listed([...(keys.length ? [plural(keys.length, "key")] : []), ...scopes.map(describe)].slice(0, 4)) +
        (scopes.length > 3 ? ` and ${plural(scopes.length - 3, "more environment")}` : "");
  const verb = users.length && canWrite ? (agents.length ? "use (the users also change)" : "use and change") : "use";
  return {
    line: `${who} will be able to ${verb} ${what}.`,
    grants: (users.length + agents.length) * targets.length,
    later: scopes.length > 0,
    production: targets.some(touchesProduction),
  };
}

/**
 * Give access to any mix of users and agents, on any mix of keys, whole environments and whole projects, in one
 * call (PK-1). A whole environment or project includes secrets added later. A user's agents follow the user; an agent
 * here is an agent identity (whose grants are all it can use).
 */
export function GiveAccess({
  open,
  onClose,
  db,
  start,
  first = [],
  onGiven,
}: {
  open: boolean;
  onClose: () => void;
  db: GrantsDb;
  start: "person" | "agent";
  /** What is chosen when it opens, such as `key:<secret id>`. Read once. */
  first?: string[];
  onGiven: (given: { people: PersonGrant[]; scopes: AgentScopeGrant[] }) => void;
}) {
  // Not `autoFocus`: a second search list on the page takes the focus for itself as it draws its first row.
  const search = useRef<HTMLInputElement>(null);
  useEffect(() => {
    if (!open) return;
    const frame = requestAnimationFrame(() => search.current?.focus());
    return () => cancelAnimationFrame(frame);
  }, [open]);
  const services = db.agents.filter((a) => a.profile?.type !== "person");
  const recipients: Recipient[] = [
    ...members
      .filter((m) => !m.invited && m.email)
      .map((m): Recipient => ({
        value: `person:${m.email}`,
        kind: "user",
        id: m.email,
        title: m.name || m.email,
        sub: m.name ? `${m.email} · ${m.role}` : m.role,
        avatar: m.avatar,
      })),
    ...(services.length ? services : db.agents).map((a): Recipient => ({
      value: `agent:${a.name}`,
      kind: "agent",
      id: a.name,
      title: agentLabel(a.name).name,
      sub:
        a.profile?.type === "person"
          ? `${AGENT_TYPE.person}${a.profile.person?.email ? ` · ${a.profile.person.email}` : ""}`
          : `Agent identity${a.description ? ` · ${a.description}` : ""}`,
      agent: a,
    })),
  ];
  // The Users tab opens on users; the Agents tab on everyone.
  const [picked, setShow] = useState<"all" | "user" | "agent" | null>(null);
  const show = picked ?? (start === "person" ? "user" : "all");
  const [who, setWho] = useState<string[]>([]);
  const [what, setWhat] = useState<string[]>(first);
  const [canWrite, setCanWrite] = useState(false);
  const [expiry, setExpiry] = useState<number | null>(null);
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const chosen = who.flatMap((v) => recipients.find((r) => r.value === v) ?? []);
  const users = chosen.filter((r) => r.kind === "user").map((r) => r.id);
  const agents = chosen.filter((r) => r.kind === "agent").map((r) => r.id);
  const targets = what.flatMap((v) => targetFrom(v, db.secrets) ?? []);
  // A user's own agent follows the user: it takes keys only.
  const followers = chosen.filter((r) => r.agent?.profile?.type === "person");
  const blocked = followers.length > 0 && targets.some((t) => !t.secret);
  const pickExpiry = expiry ?? (agents.length ? LASTS_AGENT : LASTS_USER);
  const toggle = (set: React.Dispatch<React.SetStateAction<string[]>>, v: string) =>
    set((xs) => (xs.includes(v) ? xs.filter((x) => x !== v) : [...xs, v]));
  const close = () => {
    if (busy) return;
    setError(null);
    setWhat([]);
    setWho([]);
    setShow(null);
    setExpiry(null);
    setCanWrite(false);
    setReason("");
    onClose();
  };
  const sum = chosen.length && targets.length ? summary(users, agents, targets, canWrite) : null;
  const give = (e: React.FormEvent) => {
    e.preventDefault();
    if (!sum || blocked) return;
    const secs = LASTS[pickExpiry]?.[1] ?? null;
    const expires = secs === null ? null : NOW + secs;
    const input = {
      users,
      agents,
      targets: targets.map((t) => ({ project: t.project, env: t.env, secret: t.secret?.id ?? null })),
      canWrite,
      expires,
      reason: reason.trim(),
    };
    setBusy(true);
    setError(null);
    send((w) => w.giveMany(input))
      .then((done) => {
        // On sample data nothing answers: show what the API would have made.
        const given = done ?? {
          people: users.flatMap((u) =>
            input.targets.map((t, i): PersonGrant => ({
              id: `local-${Date.now()}-${u}-${i}`,
              who: u,
              group: false,
              ...t,
              canWrite,
              expires,
              given: NOW,
              canManage: true,
            })),
          ),
          agentKeys: agents.flatMap((a) =>
            input.targets.flatMap((t) => (t.secret ? [{ secret: t.secret, agent: a, expires }] : [])),
          ),
          scopes: agents.flatMap((a) =>
            input.targets.flatMap((t, i): AgentScopeGrant[] =>
              t.secret
                ? []
                : [
                    {
                      id: `local-${Date.now()}-${a}-${i}`,
                      agent: a,
                      project: t.project,
                      env: t.env,
                      expires,
                      given: NOW,
                      includesRestricted: true,
                    },
                  ],
            ),
          ),
          unchanged: 0,
        };
        if (given.agentKeys.length)
          db.setSecrets((ss) =>
            ss.map((s) => {
              const add = given.agentKeys.filter(
                (k) => k.secret === s.id && !s.grants.some((g) => g.agent === k.agent),
              );
              return add.length
                ? {
                    ...s,
                    grants: [
                      ...s.grants,
                      ...add.map((k) => ({ agent: k.agent, expires: k.expires, mode: "relay" as const, given: NOW })),
                    ],
                  }
                : s;
            }),
          );
        onGiven({ people: given.people, scopes: given.scopes });
        db.say(`Access given: ${plural(sum.grants, "grant")}`);
        setBusy(false);
        close();
      })
      .catch((err: Error) => {
        setBusy(false);
        setError(err.message);
      });
  };
  const shownRecipients = recipients.filter((r) => (show === "all" || r.kind === show) && !who.includes(r.value));
  const userRows = shownRecipients.filter((r) => r.kind === "user");
  const agentRows = shownRecipients.filter((r) => r.kind === "agent");
  const sortKey = (x: Secret) => `${x.project}/${x.env}/${x.name}`;
  const keys = [...db.secrets].sort((x, y) => sortKey(x).localeCompare(sortKey(y)));
  const envs = projects.flatMap((p) => p.envs.map((e) => `${p.id}/${e}`));
  const free = (v: string) => !what.includes(v);
  const option = (value: string, keywords: string) => {
    const t = targetFrom(value, db.secrets);
    return (
      t && (
        <CommandItem
          key={value}
          value={value}
          keywords={[keywords]}
          onSelect={() => toggle(setWhat, value)}
          className="gap-3"
        >
          <TargetRow t={t} />
        </CommandItem>
      )
    );
  };
  if (!open) return null;
  return (
    <Modal onClose={close} wide>
      <FormSteps
        label="Give access"
        header={
          <>
            <ModalTitle>Give access</ModalTitle>
            <ModalDescription>
              Nobody is handed a value: users see the key, and agents use it through the gateway.
            </ModalDescription>
            <DocsLink topic="grants" />
          </>
        }
        submit="Give access"
        busy={busy}
        error={error}
        onSubmit={give}
        steps={[
          {
            name: "Who",
            check: () => chosen.length > 0,
            body: (tried) => (
              <Field>
                <div className="flex items-center justify-between gap-3">
                  <FieldLabel required id="give-who">
                    Who{chosen.length > 0 && ` (${chosen.length})`}
                  </FieldLabel>
                  <ToggleGroup
                    type="single"
                    value={show}
                    onValueChange={(v) => v && setShow(v as typeof show)}
                    aria-label="Show"
                    size="sm"
                  >
                    <ToggleGroupItem value="all">All</ToggleGroupItem>
                    <ToggleGroupItem value="user">Users</ToggleGroupItem>
                    <ToggleGroupItem value="agent">Agents</ToggleGroupItem>
                  </ToggleGroup>
                </div>
                {chosen.length > 0 && (
                  <div
                    className="grid max-h-28 gap-1.5 overflow-y-auto"
                    aria-label="Chosen users and agents"
                    role="list"
                  >
                    {chosen.map((r) => (
                      <div role="listitem" key={r.value}>
                        <Picked label={`Remove ${r.title}`} onRemove={() => toggle(setWho, r.value)}>
                          <RecipientRow r={r} />
                        </Picked>
                      </div>
                    ))}
                  </div>
                )}
                <Command
                  label="Search users and agents"
                  filter={everyWord}
                  className="h-auto rounded-md border shadow-none"
                >
                  <CommandInput aria-required ref={search} placeholder="Search users and agents" />
                  <CommandList className="max-h-52">
                    <CommandEmpty>No user or agent matches.</CommandEmpty>
                    {userRows.length > 0 && (
                      <CommandGroup heading="Users">
                        {userRows.map((r) => (
                          <CommandItem
                            key={r.value}
                            value={r.value}
                            keywords={[r.title, r.sub, "user"]}
                            onSelect={() => toggle(setWho, r.value)}
                            className="gap-3"
                          >
                            <RecipientRow r={r} />
                          </CommandItem>
                        ))}
                      </CommandGroup>
                    )}
                    {agentRows.length > 0 && (
                      <CommandGroup heading="Agents">
                        {agentRows.map((r) => (
                          <CommandItem
                            key={r.value}
                            value={r.value}
                            keywords={[r.title, r.sub, "agent"]}
                            onSelect={() => toggle(setWho, r.value)}
                            className="gap-3"
                          >
                            <RecipientRow r={r} />
                          </CommandItem>
                        ))}
                      </CommandGroup>
                    )}
                  </CommandList>
                </Command>
                {tried && chosen.length === 0 && <FieldError>Pick a user or an agent.</FieldError>}
              </Field>
            ),
          },
          {
            name: "Access",
            check: () => targets.length > 0 && !blocked,
            body: (tried) => (
              <>
                <Field>
                  <FieldLabel required id="give-what">
                    Access to{targets.length > 0 && ` (${targets.length})`}
                  </FieldLabel>
                  {targets.length > 0 && (
                    <div
                      className="grid max-h-28 gap-1.5 overflow-y-auto"
                      aria-label="Chosen keys, environments and projects"
                      role="list"
                    >
                      {targets.map((t) => (
                        <div role="listitem" key={t.value}>
                          <Picked label={`Remove ${describe(t)}`} onRemove={() => toggle(setWhat, t.value)}>
                            <TargetRow t={t} />
                          </Picked>
                        </div>
                      ))}
                    </div>
                  )}
                  <Command
                    label="Search keys, environments and projects"
                    filter={everyWord}
                    className="h-auto rounded-md border shadow-none"
                  >
                    <CommandInput aria-required placeholder="Search keys, environments and projects" />
                    <CommandList className="max-h-40">
                      <CommandEmpty>Nothing matches.</CommandEmpty>
                      {projects.some((p) => free(`project:${p.id}`)) && (
                        <CommandGroup heading="Whole projects">
                          {projects
                            .filter((p) => free(`project:${p.id}`))
                            .map((p) => option(`project:${p.id}`, `${p.id} all secrets every environment project`))}
                        </CommandGroup>
                      )}
                      {envs.some((e) => free(`env:${e}`)) && (
                        <CommandGroup heading="Whole environments">
                          {envs
                            .filter((e) => free(`env:${e}`))
                            .map((e) => option(`env:${e}`, `${e.replace("/", " ")} all secrets environment`))}
                        </CommandGroup>
                      )}
                      {keys.some((s) => free(`key:${s.id}`)) && (
                        <CommandGroup heading="Keys">
                          {keys
                            .filter((s) => free(`key:${s.id}`))
                            .map((s) => option(`key:${s.id}`, `${s.name} ${s.project} ${s.env} key`))}
                        </CommandGroup>
                      )}
                    </CommandList>
                  </Command>
                  {tried && targets.length === 0 && <FieldError>Pick a key, an environment or a project.</FieldError>}
                  {targets.some((t) => !t.secret) && (
                    <FieldDescription>
                      Whole environments and projects stay current: secrets added later are included, and for a project,
                      new environments too.
                    </FieldDescription>
                  )}
                </Field>

                {blocked && (
                  <Alert variant="destructive">
                    <AlertDescription>
                      {listed(followers.map((r) => r.title))} {followers.length === 1 ? "follows" : "follow"} the user
                      who connected {followers.length === 1 ? "it" : "them"}, so{" "}
                      {followers.length === 1 ? "it takes" : "they take"} keys only. Give that user the environment or
                      project instead.
                    </AlertDescription>
                  </Alert>
                )}
              </>
            ),
          },
          {
            name: "Terms",
            body: (
              <>
                {users.length > 0 && targets.length > 0 && (
                  <FieldSet>
                    <FieldLegend variant="label">Users can</FieldLegend>
                    <RadioGroup
                      value={canWrite ? "write" : "use"}
                      onValueChange={(v) => setCanWrite(v === "write")}
                      aria-label="Users can"
                      className="grid-cols-2"
                    >
                      {(
                        [
                          ["use", "Use", "See the key; their agents use it."],
                          ["write", "Use and change", "Also save new versions."],
                        ] as const
                      ).map(([v, t, d]) => (
                        <FieldLabel key={v} htmlFor={`give-can-${v}`}>
                          <Field orientation="horizontal">
                            <FieldContent>
                              <FieldTitle>{t}</FieldTitle>
                              <FieldDescription>{d}</FieldDescription>
                            </FieldContent>
                            <RadioGroupItem value={v} id={`give-can-${v}`} />
                          </Field>
                        </FieldLabel>
                      ))}
                    </RadioGroup>
                  </FieldSet>
                )}

                {sum && (
                  <Field>
                    <FieldLabel id="give-lasts">Lasts for</FieldLabel>
                    <ToggleGroup
                      type="single"
                      value={String(pickExpiry)}
                      onValueChange={(v) => v && setExpiry(Number(v))}
                      aria-labelledby="give-lasts"
                      className="w-full flex-wrap"
                    >
                      {LASTS.map(([l], i) => (
                        <ToggleGroupItem key={l} value={String(i)} className="min-w-fit flex-1 px-2">
                          {l}
                        </ToggleGroupItem>
                      ))}
                    </ToggleGroup>
                    {agents.length > 0 && LASTS[pickExpiry]?.[1] === null && (
                      <FieldDescription>
                        An agent identity's grant with no end lasts 6 months while the workspace policy for agent
                        identity grants is on.
                      </FieldDescription>
                    )}
                  </Field>
                )}

                {sum && (
                  <Field>
                    <FieldLabel htmlFor="give-reason">Reason</FieldLabel>
                    <Input
                      id="give-reason"
                      value={reason}
                      maxLength={256}
                      placeholder="Kept with each grant"
                      onChange={(e) => setReason(e.target.value)}
                    />
                  </Field>
                )}

                {sum && !blocked && (
                  <Alert>
                    <ShieldCheck />
                    <AlertTitle>{plural(sum.grants, "grant")} to give</AlertTitle>
                    <AlertDescription>
                      {[
                        sum.line,
                        sum.later && "Secrets added later to these environments and projects are included.",
                        sum.production && "This includes production.",
                        users.length > 0 && "The users' agents follow their access.",
                      ]
                        .filter(Boolean)
                        .join(" ")}
                    </AlertDescription>
                  </Alert>
                )}
              </>
            ),
          },
        ]}
      />
    </Modal>
  );
}
