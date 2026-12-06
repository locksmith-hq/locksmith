// Agent Gateway > Grants: who may use which secret, across the workspace. Agents: one row per agent grant, with
// search, filters, a kebab per row and bulk changes for the rows ticked; reads and changes the console's one copy of
// secrets (Console.tsx), so the agent panel and the Secrets pages agree at once. Users: keys and environments given
// to a user (PK-1 to PK-7), which add to their project role and reach every agent they connected.
import { AGENT_TYPE } from "./agentName";
import { useMemo, useState } from "react";
import { Bot, KeyRound, Layers, Search, ShieldCheck, User } from "lucide-react";
import { ActionBar } from "@locksmith-hq/ui/action-bar";
import { AgentLogo, agentLabel } from "@locksmith-hq/ui/agent-logo";
import { Alert, AlertDescription } from "@locksmith-hq/ui/alert";
import { Avatar, AvatarFallback } from "@locksmith-hq/ui/avatar";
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
  FieldLabel,
  FieldLegend,
  FieldSet,
  FieldTitle,
} from "@locksmith-hq/ui/field";
import { InputGroup, InputGroupAddon, InputGroupInput } from "@locksmith-hq/ui/input-group";
import { Item, ItemActions } from "@locksmith-hq/ui/item";
import { Label } from "@locksmith-hq/ui/label";
import { RadioGroup, RadioGroupItem } from "@locksmith-hq/ui/radio-group";
import { RowActions } from "@locksmith-hq/ui/row-actions";
import {
  Sheet,
  SheetBody,
  SheetContent,
  SheetDescription,
  SheetFooter,
  SheetHeader,
  SheetTitle,
} from "@locksmith-hq/ui/sheet";
import { Tabs, TabsList, TabsTrigger } from "@locksmith-hq/ui/tabs";
import { ToggleGroup, ToggleGroupItem } from "@locksmith-hq/ui/toggle-group";
import { Dropdown, Option } from "../Dropdown";
import { members, personGrants, projects, type Agent, type Grant, type PersonGrant, type Secret } from "./data";
import { DAY, HOUR, Head, Icon, NOW, ago, inTime, plural, warn } from "./kit";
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
            type: agent?.profile?.type === "person" ? AGENT_TYPE.person : "Service",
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
          <AgentLogo
            logo={p?.logo ?? p?.product ?? (r.agent?.icon === "s_claude" ? "claude" : null)}
            name={r.g.agent}
            type={p?.type ?? "service"}
            size={28}
          />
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
          <a className="mono strong truncate" href={`#/secrets/${r.s.project}/secrets/${r.s.env}`} title={r.s.name}>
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
      // A person's agent holds what its person may use now (GP-2); a service agent holds what it was given.
      access: (
        <span className="grid justify-items-start gap-0.5">
          <Badge variant="secondary">{r.access}</Badge>
          <span className="small text-muted-foreground">
            {r.agent?.profile?.type === "person" ? "From the user's access" : "Given"}
          </span>
        </span>
      ),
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
            { label: "Open secret", run: () => (location.hash = `#/secrets/${r.s.project}/secrets/${r.s.env}`) },
            { label: "Revoke", run: () => setRevoking([r]), danger: true },
          ]}
        />
      ),
    };
  });
  const rowOf = (row: DataTableRow) => byId.get(row.id);

  return (
    <section>
      <Head
        title="Grants"
        sub="Who may use which secret: users and their agents, and service agents. A grant never hands anyone the value."
      >
        <Button type="button" onClick={() => setGiving(true)}>
          <Icon name="plus" />
          Give access
        </Button>
      </Head>
      <Tabs value={tab} onValueChange={(v) => setTab(v as typeof tab)} className="mb-4">
        <TabsList variant="line" aria-label="Grants">
          <TabsTrigger value="agents">
            Agents <span className="n">{all.length}</span>
          </TabsTrigger>
          <TabsTrigger value="people">
            Users <span className="n">{people.length}</span>
          </TabsTrigger>
        </TabsList>
      </Tabs>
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
            className="mb-4"
            defaultValue={start}
            onChange={(v) => {
              setFilters(v);
              setPicked([]);
            }}
            filters={[
              { key: "person", label: "User", options: options((r) => r.person) },
              { key: "agent", label: "Agent", options: options((r) => r.g.agent) },
              { key: "type", label: "Agent type", options: [AGENT_TYPE.person, "Service"] },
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
            <InputGroup className="h-8 w-64">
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
          {all.length === 0 ? (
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
              A user's agent can use what its user may use, through the user's projects. Give a service agent access to
              the secrets it needs here.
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
                  { key: "access", label: "Access" },
                  { key: "given", label: "Given", sortable: true, sortBy: (row) => rowOf(row)?.g.given ?? 0 },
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
        onGivenPerson={(g) => {
          setPeople((rows) => [...rows.filter((r) => r.id !== g.id), g]);
          setTab("people");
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
          <DialogHeader>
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

/** A member's display name: their name when the console knows it, else their email. */
const personName = (email: string) => members.find((m) => m.email === email)?.name || email;
/** The agents a person connected, which follow what the person may use (GP-2). */
const agentsOf = (agents: Agent[], email: string) =>
  agents.filter((a) => a.profile?.type === "person" && personOf(a) === email);
const isProduction = (project: string, env: string) =>
  projects.find((x) => x.id === project)?.prod.includes(env) ?? false;

/** What a person's grant is on, in words. */
function targetOf(g: Pick<PersonGrant, "secret" | "project" | "env">, secrets: Secret[]) {
  const s = g.secret ? secrets.find((x) => x.id === g.secret) : null;
  return g.secret
    ? `${s?.name ?? "A removed secret"} in ${g.project}/${g.env}`
    : `every secret in ${g.project}/${g.env}`;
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
          <a className="mono strong truncate" href={`#/secrets/${g.project}/secrets/${g.env}`}>
            {g.secret ? (s?.name ?? "A removed secret") : "All secrets"}
          </a>
          <span className="small flex items-center gap-1.5 text-muted-foreground">
            {place(g.project, g.env)}
            {isProduction(g.project, g.env) && <Badge className="tag-prod">Production</Badge>}
            {s?.restricted && <Badge variant="outline">Restricted</Badge>}
          </span>
        </span>
      ),
      can: <Badge variant="secondary">{g.canWrite ? "Use and change" : "Use"}</Badge>,
      given: <span className="text-muted-foreground">{ago(g.given)}</span>,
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
            { label: "Open secrets", run: () => (location.hash = `#/secrets/${g.project}/secrets/${g.env}`) },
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
          A project role gives a user its secrets. Give one key, or one environment, to someone outside the project or
          to a restricted secret here. Their agents follow at once.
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
            <DialogHeader>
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

/** Initials for a user's avatar: "Tomer Levy" is TL, "sam@acme.example" is S. */
const initials = (name: string) =>
  name
    .split(/[\s@.]+/)
    .filter(Boolean)
    .slice(0, name.includes("@") ? 1 : 2)
    .map((w) => w[0]!.toUpperCase())
    .join("");

/** Who Give access can choose: a workspace user, or an agent. */
interface Recipient {
  value: string;
  kind: "user" | "agent";
  /** The member's email, or the agent's name. */
  id: string;
  title: string;
  sub: string;
  agent?: Agent;
}

/** A user or an agent as one row: its picture, name, a line under it and what kind it is. */
function RecipientRow({ r }: { r: Recipient }) {
  const p = r.agent?.profile;
  return (
    <>
      {r.kind === "user" ? (
        <Avatar>
          <AvatarFallback>{initials(r.title)}</AvatarFallback>
        </Avatar>
      ) : (
        <AgentLogo
          logo={p?.logo ?? p?.product ?? (r.agent?.icon === "s_claude" ? "claude" : null)}
          name={r.id}
          type={p?.type ?? "service"}
          size={32}
        />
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

/** A choice already made, shown as a card with a way to change it. */
function Chosen({ children, onChange, label }: { children: React.ReactNode; onChange: () => void; label: string }) {
  return (
    <Item variant="outline" className="flex-nowrap gap-3 px-3 py-2.5">
      {children}
      <ItemActions>
        <Button type="button" variant="ghost" size="sm" onClick={onChange} aria-label={label}>
          Change
        </Button>
      </ItemActions>
    </Item>
  );
}

/** The secret or environment a grant would cover, as one row: icon, name and where it lives. */
function TargetRow({ value, db }: { value: string; db: GrantsDb }) {
  const key = value.startsWith("key:") ? db.secrets.find((s) => s.id === value.slice(4)) : undefined;
  const env = value.startsWith("env:") ? value.slice(4) : null;
  const project = key?.project ?? env?.split("/")[0] ?? "";
  const envName = key?.env ?? env?.split("/").slice(1).join("/") ?? "";
  const prod = projects.find((x) => x.id === project)?.prod.includes(envName);
  return (
    <>
      <span className="flex size-8 shrink-0 items-center justify-center rounded-md bg-muted text-muted-foreground">
        {key ? <KeyRound className="size-4" /> : <Layers className="size-4" />}
      </span>
      <span className="grid min-w-0 flex-1 gap-0.5">
        <span className={`truncate font-semibold text-foreground ${key ? "mono" : ""}`}>
          {key ? key.name : "All secrets"}
        </span>
        <span className="small truncate font-normal text-muted-foreground">
          {project} / {envName}
        </span>
      </span>
      {prod && <Badge className="tag-prod">Production</Badge>}
    </>
  );
}

/**
 * Give access, to a user or to an agent, from one picker (PK-1). Type to find a user or an agent; each result says
 * which it is. A user gets one key or a whole environment, to use or to use and change, and every agent they
 * connected follows; an agent (chiefly a service agent, whose grants are all it can use) gets one key.
 */
function GiveAccess({
  open,
  onClose,
  db,
  start,
  onGivenPerson,
}: {
  open: boolean;
  onClose: () => void;
  db: GrantsDb;
  start: "person" | "agent";
  onGivenPerson: (g: PersonGrant) => void;
}) {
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
      })),
    ...(services.length ? services : db.agents).map((a): Recipient => ({
      value: `agent:${a.name}`,
      kind: "agent",
      id: a.name,
      title: agentLabel(a.name).name,
      sub:
        a.profile?.type === "person"
          ? `${AGENT_TYPE.person}${a.profile.person?.email ? ` · ${a.profile.person.email}` : ""}`
          : `Service agent${a.description ? ` · ${a.description}` : ""}`,
      agent: a,
    })),
  ];
  // The People tab opens on users; the Agents tab on everyone.
  const [picked, setShow] = useState<"all" | "user" | "agent" | null>(null);
  const show = picked ?? (start === "person" ? "user" : "all");
  const [who, setWho] = useState("");
  const [target, setTarget] = useState("");
  const [canWrite, setCanWrite] = useState(false);
  const [expiry, setExpiry] = useState<number | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const chosen = recipients.find((r) => r.value === who);
  const toPerson = chosen?.kind === "user";
  const name = chosen?.id ?? "";
  const sortKey = (x: Secret) => `${x.project}/${x.env}/${x.name}`;
  // An agent is offered the secrets it does not hold yet; a user, every secret and every environment.
  const keys = !chosen
    ? []
    : db.secrets
        .filter((s) => toPerson || !s.grants.some((g) => g.agent === name))
        .sort((x, y) => sortKey(x).localeCompare(sortKey(y)));
  const envs = toPerson ? [...new Set(db.secrets.map((s) => `${s.project}/${s.env}`))].sort() : [];
  const chosenTarget =
    target && (target.startsWith("env:") ? envs.includes(target.slice(4)) : keys.some((s) => `key:${s.id}` === target))
      ? target
      : "";
  const chosenKey = chosenTarget.startsWith("key:")
    ? db.secrets.find((s) => s.id === chosenTarget.slice(4))
    : undefined;
  const chosenEnv = chosenTarget.startsWith("env:") ? chosenTarget.slice(4) : null;
  const where = chosenKey
    ? { project: chosenKey.project, env: chosenKey.env, secret: chosenKey.id }
    : chosenEnv
      ? { project: chosenEnv.split("/")[0]!, env: chosenEnv.split("/").slice(1).join("/"), secret: null }
      : null;
  const expiries = toPerson ? PERSON_EXPIRY : EXPIRY;
  const pickExpiry = expiry ?? (toPerson ? 0 : DEFAULT_EXPIRY);
  const close = () => {
    if (busy) return;
    setError(null);
    setTarget("");
    setWho("");
    setShow(null);
    setExpiry(null);
    setCanWrite(false);
    onClose();
  };
  // What will happen, in one line, before anything is given.
  const followers = toPerson ? agentsOf(db.agents, name).length : 0;
  const preview = !where
    ? ""
    : toPerson
      ? `${personName(name)}${followers ? ` and their ${plural(followers, "agent")}` : ""} will be able to ${
          canWrite ? "use and change" : "use"
        } ${targetOf(where, db.secrets)}${followers ? "" : ", and so will any agent they connect"}.`
      : `${agentLabel(name).name} will be able to use ${targetOf(where, db.secrets)} through the gateway.`;
  const give = (e: React.FormEvent) => {
    e.preventDefault();
    if (!where || !name) return;
    const secs = expiries[pickExpiry]?.[1] ?? null;
    const expires = secs === null ? null : NOW + secs;
    setBusy(true);
    setError(null);
    const done = toPerson
      ? send((w) => w.giveAccess(name, where.project, where.env, where.secret, canWrite, expires)).then((g) => {
          onGivenPerson(
            g ?? {
              id: `local-${Date.now()}`,
              who: name,
              group: false,
              ...where,
              canWrite,
              expires,
              given: NOW,
              canManage: true,
            },
          );
          db.say(preview);
        })
      : send((w) => w.grant(where.secret!, name, expires)).then(() => {
          db.setSecrets((ss) =>
            ss.map((s) =>
              s.id === where.secret
                ? { ...s, grants: [...s.grants, { agent: name, expires, mode: "relay", given: NOW }] }
                : s,
            ),
          );
          db.say(`${agentLabel(name).name} can now use ${targetOf(where, db.secrets)}`);
        });
    done
      .then(() => {
        setBusy(false);
        close();
      })
      .catch((err: Error) => {
        setBusy(false);
        setError(err.message);
      });
  };
  const listed = recipients.filter((r) => show === "all" || r.kind === show);
  const users = listed.filter((r) => r.kind === "user");
  const agents = listed.filter((r) => r.kind === "agent");
  const targetLabel = (v: string) => {
    const s = v.startsWith("key:") ? db.secrets.find((x) => x.id === v.slice(4)) : undefined;
    return s ? `${s.name} ${s.project} ${s.env}` : `all secrets ${v.slice(4).replace("/", " ")}`;
  };
  return (
    <Sheet open={open} onOpenChange={(o) => !o && close()}>
      <SheetContent className="data-[side=right]:w-full data-[side=right]:sm:max-w-md">
        <form className="flex h-full min-h-0 flex-col" onSubmit={give}>
          <SheetHeader>
            <SheetTitle>Give access</SheetTitle>
            <SheetDescription>
              Give a user or an agent a key. Nobody is handed the value: users see the key, and agents use it through
              the gateway.
            </SheetDescription>
          </SheetHeader>
          <SheetBody className="grid grid-cols-[minmax(0,1fr)] content-start gap-6 pb-2">
            <Field>
              <div className="flex items-center justify-between gap-3">
                <FieldLabel id="give-who">Who</FieldLabel>
                {!chosen && (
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
                )}
              </div>
              {chosen ? (
                <Chosen
                  label={`Change who: ${chosen.title}`}
                  onChange={() => {
                    setWho("");
                    setTarget("");
                    setExpiry(null);
                    setCanWrite(false);
                  }}
                >
                  <RecipientRow r={chosen} />
                </Chosen>
              ) : (
                <Command label="Search users and agents" className="h-auto shadow-none">
                  <CommandInput autoFocus placeholder="Search users and agents" />
                  <CommandList className="max-h-96">
                    <CommandEmpty>No user or agent matches.</CommandEmpty>
                    {users.length > 0 && (
                      <CommandGroup heading="Users">
                        {users.map((r) => (
                          <CommandItem
                            key={r.value}
                            value={r.value}
                            keywords={[r.title, r.sub, "user"]}
                            onSelect={() => setWho(r.value)}
                            className="gap-3"
                          >
                            <RecipientRow r={r} />
                          </CommandItem>
                        ))}
                      </CommandGroup>
                    )}
                    {agents.length > 0 && (
                      <CommandGroup heading="Agents">
                        {agents.map((r) => (
                          <CommandItem
                            key={r.value}
                            value={r.value}
                            keywords={[r.title, r.sub, "agent"]}
                            onSelect={() => setWho(r.value)}
                            className="gap-3"
                          >
                            <RecipientRow r={r} />
                          </CommandItem>
                        ))}
                      </CommandGroup>
                    )}
                  </CommandList>
                </Command>
              )}
            </Field>

            {chosen && (
              <Field>
                <FieldLabel id="give-what">{toPerson ? "Key or environment" : "Secret"}</FieldLabel>
                {chosenTarget ? (
                  <Chosen label="Change what" onChange={() => setTarget("")}>
                    <TargetRow value={chosenTarget} db={db} />
                  </Chosen>
                ) : keys.length === 0 ? (
                  <p className="small text-muted-foreground">
                    {agentLabel(name).name} already holds every secret in this workspace.
                  </p>
                ) : (
                  <Command
                    label={toPerson ? "Search keys and environments" : "Search secrets"}
                    className="h-auto shadow-none"
                  >
                    <CommandInput
                      autoFocus
                      placeholder={toPerson ? "Search secrets, projects and environments" : "Search secrets"}
                    />
                    <CommandList className="max-h-96">
                      <CommandEmpty>No secret matches.</CommandEmpty>
                      {envs.length > 0 && (
                        <CommandGroup heading="Whole environments">
                          {envs.map((e) => (
                            <CommandItem
                              key={e}
                              value={`env:${e}`}
                              keywords={[targetLabel(`env:${e}`)]}
                              onSelect={() => setTarget(`env:${e}`)}
                              className="gap-3"
                            >
                              <TargetRow value={`env:${e}`} db={db} />
                            </CommandItem>
                          ))}
                        </CommandGroup>
                      )}
                      <CommandGroup heading={toPerson ? "One key" : "Secrets"}>
                        {keys.map((s) => (
                          <CommandItem
                            key={s.id}
                            value={`key:${s.id}`}
                            keywords={[targetLabel(`key:${s.id}`)]}
                            onSelect={() => setTarget(`key:${s.id}`)}
                            className="gap-3"
                          >
                            <TargetRow value={`key:${s.id}`} db={db} />
                          </CommandItem>
                        ))}
                      </CommandGroup>
                    </CommandList>
                  </Command>
                )}
              </Field>
            )}

            {where && toPerson && (
              <FieldSet>
                <FieldLegend variant="label">Can</FieldLegend>
                <RadioGroup
                  value={canWrite ? "write" : "use"}
                  onValueChange={(v) => setCanWrite(v === "write")}
                  aria-label="Can"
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

            {where && (
              <Field>
                <FieldLabel id="give-lasts">Lasts for</FieldLabel>
                <ToggleGroup
                  type="single"
                  value={String(pickExpiry)}
                  onValueChange={(v) => v && setExpiry(Number(v))}
                  aria-labelledby="give-lasts"
                  className="w-full flex-wrap"
                >
                  {expiries.map(([l], i) => (
                    <ToggleGroupItem key={l} value={String(i)} className="min-w-fit flex-1 px-2">
                      {l}
                    </ToggleGroupItem>
                  ))}
                </ToggleGroup>
              </Field>
            )}

            {preview && (
              <Alert>
                <ShieldCheck />
                <AlertDescription>{preview}</AlertDescription>
              </Alert>
            )}
            {error && (
              <Alert variant="destructive">
                <AlertDescription>{error}</AlertDescription>
              </Alert>
            )}
          </SheetBody>
          <SheetFooter>
            <Button type="submit" disabled={busy || !where || !name}>
              Give access
            </Button>
            <Button variant="outline" type="button" onClick={close} disabled={busy}>
              Cancel
            </Button>
          </SheetFooter>
        </form>
      </SheetContent>
    </Sheet>
  );
}
