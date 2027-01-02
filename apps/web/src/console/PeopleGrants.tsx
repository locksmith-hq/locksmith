// The grants of users, and of whole environments.
import { DAY, HOUR, NOW, When, agentLogoOf, inTime, plural, warn } from "./kit";
import type { GrantsDb, Row } from "./Grants";
import { useState } from "react";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@locksmith-hq/ui/dialog";
import { AgentLogo, agentLabel } from "@locksmith-hq/ui/agent-logo";
import { Label } from "@locksmith-hq/ui/label";
import { Dropdown, Option } from "../Dropdown";
import { Alert, AlertDescription } from "@locksmith-hq/ui/alert";
import { Button } from "@locksmith-hq/ui/button";
import { memberName, members, projects, type Agent, type AgentScopeGrant, type PersonGrant, type Secret } from "./data";
import { send } from "./live";
import { DataTable, type DataTableRow } from "@locksmith-hq/ui/data-table";
import { agentHref } from "./agentName";
import { isProduction } from "./TargetPicker";
import { Badge } from "@locksmith-hq/ui/badge";
import { RowActions } from "@locksmith-hq/ui/row-actions";
import { ConfirmDialog } from "@locksmith-hq/ui/confirm-dialog";
import { personOf } from "./Sessions";
import { part } from "./page-key";
import { EmptyState } from "@locksmith-hq/ui/empty-state";
import { InputGroup, InputGroupAddon, InputGroupInput } from "@locksmith-hq/ui/input-group";
import { Search } from "lucide-react";
import { PictureAvatar } from "@locksmith-hq/ui/avatar-upload";

/** How long a grant lasts, as offered when giving or changing one. */
export const EXPIRY: [label: string, secs: number | null][] = [
  ["1 hour", HOUR],
  ["8 hours", 8 * HOUR],
  ["1 day", DAY],
  ["7 days", 7 * DAY],
  ["30 days", 30 * DAY],
  ["No expiry", null],
];
export const DEFAULT_EXPIRY = 3; // 7 days
/** How long a key given to a user lasts (PK-7): until removed by default. */
const PERSON_EXPIRY: [label: string, secs: number | null][] = [
  ["Until removed", null],
  ["1 day", DAY],
  ["7 days", 7 * DAY],
  ["30 days", 30 * DAY],
  ["90 days", 90 * DAY],
];

export const expiryOf = (e: number | null): Row["expiry"] =>
  e === null ? "No expiry" : e <= NOW ? "Expired" : e - NOW <= DAY ? "Ends within a day" : "Has an end date";
export const ends = (e: number | null) => (e === null ? "No expiry" : e <= NOW ? "Expired" : inTime(e));
export const where = (r: Row) => `${r.s.name} in ${r.s.project}/${r.s.env}`;

export function ChangeExpiry({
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
export function ScopeGrants({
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
          `The agent can no longer use ${what(revoking)} through Locksmith, from its next call. Keys given to it one by one stay.`}
      </ConfirmDialog>
    </div>
  );
}

/** The agents a person connected, which follow what the person may use (GP-2). */
const agentsOf = (agents: Agent[], email: string) =>
  agents.filter((a) => a.profile?.type === "person" && personOf(a) === email);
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
export function PeopleGrants({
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
      [g.who, memberName(g.who), g.project, g.env, targetOf(g, db.secrets)].join(" ").toLowerCase().includes(needle),
  );
  const replace = (g: PersonGrant) => setRows((rows) => rows.map((r) => (r.id === g.id ? g : r)));
  const change = (g: PersonGrant, c: { expires?: number | null; canWrite?: boolean }) =>
    send((w) => w.changeAccess(g.id, c)).then((done) => {
      replace(done ?? { ...g, ...c, given: "expires" in c ? NOW : g.given });
      db.say(
        c.canWrite === undefined
          ? `${memberName(g.who)} keeps ${targetOf(g, db.secrets)} ${c.expires ? inTime(c.expires) : "until removed"}`
          : `${memberName(g.who)} can now ${c.canWrite ? "use and change" : "use"} ${targetOf(g, db.secrets)}`,
      );
    });
  const remove = (g: PersonGrant) =>
    send((w) => w.removeAccess(g.id)).then(() => {
      setRows((rows) => rows.filter((r) => r.id !== g.id));
      db.say(`${memberName(g.who)} and their agents no longer have ${targetOf(g, db.secrets)}`);
    });

  const rows: DataTableRow[] = shown.map((g) => {
    const s = g.secret ? db.secrets.find((x) => x.id === g.secret) : null;
    const agents = g.group ? [] : agentsOf(db.agents, g.who);
    return {
      id: g.id,
      who: (
        <span className="grid min-w-0 gap-0.5">
          <span className="truncate font-semibold">{g.group ? `Group ${g.who}` : memberName(g.who)}</span>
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
          name={`${memberName(g.who)} on ${targetOf(g, db.secrets)}`}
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
        title={removing ? `Remove ${memberName(removing.who)}'s access?` : ""}
        confirmLabel="Remove"
      >
        {removing &&
          `${memberName(removing.who)} and their agents lose ${targetOf(removing, db.secrets)}, from the agents' next call. Their project role, if any, stays.`}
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
                    name={memberName(renewing.who)}
                    src={members.find((m) => m.email === renewing.who)?.avatar}
                  />
                )
              }
              iconTone="plain"
            >
              <DialogTitle>{renewing ? `Renew ${memberName(renewing.who)}'s access` : "Renew"}</DialogTitle>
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
