// The environments of one project. They are the project's own: copied from the workspace's default environments
// when the project was made, then added, removed and tagged here. Any environment can be tagged
// production; production ones are marked wherever the console names them.
import { part } from "./page-key";
import { Badge } from "@locksmith-hq/ui/badge";
import { Button } from "@locksmith-hq/ui/button";
import { Card } from "@locksmith-hq/ui/card";
import { ConfirmDialog } from "@locksmith-hq/ui/confirm-dialog";
import { Input } from "@locksmith-hq/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@locksmith-hq/ui/select";
import { Switch } from "@locksmith-hq/ui/switch";
import { Bot } from "lucide-react";
import { useEffect, useState } from "react";
import { toast } from "sonner";
import { choiceName, LimitsModal } from "./AgentLimits";
import * as seed from "./data";
import { write } from "./live";
import { paid } from "./paid";
import { RowActions } from "@locksmith-hq/ui/row-actions";
import { envName } from "./Environments";
import { Head, warn } from "./kit";
import { EmptyState } from "@locksmith-hq/ui/empty-state";
import { inTime } from "./time";

const without = (xs: string[], x: string) => xs.filter((v) => v !== x);

/** `embedded`: a part of the Project Settings page, so it has no page heading of its own. */
export function ProjectEnvironments({ p, embedded }: { p: seed.Project; embedded?: boolean }) {
  const [, redraw] = useState(0);
  const [gone, setGone] = useState<string | null>(null);
  // Taking the tag off a production environment asks first: its guards go with it.
  const [untag, setUntag] = useState<string | null>(null);
  const [limiting, setLimiting] = useState<string | null>(null);
  const [routing, setRouting] = useState<string | null>(null);
  const [draft, setDraft] = useState("");
  // Who may give production access also decides the production tag (owners, admins, the project's admins): the
  // server refuses anyone else, so the console offers them neither the tag nor removing a production environment.
  const [access, setAccess] = useState<AccessList | null>(null);
  useEffect(() => {
    if (!seed.live.on) return;
    write(
      (r) => r.productionAccess(p.id),
      (l) => l && setAccess(l),
      () => setAccess({ canManage: false, items: [] }),
    );
  }, [p.id]);
  // Choosing who approves is a paid page's, and its API takes only an owner or admin.
  const Approvers = paid.pages["environments/approvers"];
  const role = seed.viewer()?.role;
  const choosesApprovers = Approvers !== undefined && (role === "Owner" || role === "Admin");
  const managesProduction = !seed.live.on || (access?.canManage ?? false);
  const change = (f: () => void) => {
    f();
    redraw((n) => n + 1);
  };

  const remove = (e: string) =>
    write(
      (r) => r.deleteEnv(p.id, e),
      () =>
        change(() => {
          p.envs = without(p.envs, e);
          p.prod = without(p.prod, e);
          seed.moveLimits(p, e);
          setGone(null);
          toast.success(`Removed ${e}`);
        }),
      warn,
    );
  const tag = (e: string, production: boolean) =>
    write(
      (r) => r.setProduction(p.id, e, production),
      () =>
        change(() => {
          p.prod = production ? [...p.prod, e] : without(p.prod, e);
          setUntag(null);
          toast.success(production ? `${e} is tagged production` : `${e} is no longer production`);
        }),
      warn,
    );
  const add = () => {
    const v = envName(draft);
    if (v && p.envs.includes(v)) warn(`${p.id} already has ${v}`);
    else if (v)
      write(
        (r) => r.createEnv(p.id, v),
        () =>
          change(() => {
            p.envs = [...p.envs, v];
            toast.success(`Added ${v}`);
          }),
        warn,
      );
    setDraft("");
  };

  const Wrap = embedded ? "div" : "section";
  return (
    <Wrap className={embedded ? "mb-4" : undefined}>
      {!embedded && <Head title="Environments" />}
      <div className="grid gap-4">
        <Card variant="panel" className="panel form">
          <h2>Environments</h2>
          <p className="muted">
            Each environment holds its own set of secrets. Tag the ones that are production: they are marked everywhere,
            and members and their agents reach them only with production access.
          </p>
          <ul className="plain my-4 overflow-hidden rounded-lg border border-border bg-card [&>li]:flex [&>li]:min-h-11 [&>li]:items-center [&>li]:gap-2.5 [&>li]:px-4 [&>li]:py-1.5 [&>li+li]:border-t [&>li+li]:border-border">
            {p.envs.map((e) => {
              const prod = p.prod.includes(e);
              return (
                <li key={e}>
                  <span className="flex min-w-0 flex-1 flex-wrap items-center gap-x-2.5 gap-y-1">
                    <a
                      className="mono ls-link min-w-0 wrap-anywhere"
                      href={`#/secrets/${part(p.id)}/secrets/${part(e)}`}
                    >
                      {e}
                    </a>
                    {prod && <Badge className="tag-prod">Production</Badge>}
                    {p.agentLimits?.[e] && (
                      <span className="muted inline-flex min-w-0 items-center gap-1.5 text-[13px]">
                        <Bot className="size-3.5 shrink-0" aria-hidden />
                        <span className="sr-only">Agents:</span>
                        {choiceName(p.agentLimits[e].limits)}
                      </span>
                    )}
                  </span>
                  <RowActions
                    name={e}
                    actions={[
                      {
                        label: "Open secrets",
                        run: () => (location.hash = `#/secrets/${part(p.id)}/secrets/${part(e)}`),
                      },
                      ...(managesProduction ? [{ label: "Limit agents", run: () => setLimiting(e) }] : []),
                      ...(choosesApprovers ? [{ label: "Agent approvers", run: () => setRouting(e) }] : []),
                      ...(!managesProduction
                        ? []
                        : prod
                          ? [{ label: "Remove production tag", run: () => setUntag(e) }]
                          : [{ label: "Tag as production", run: () => tag(e, true) }]),
                      ...(p.envs.length > 1 && (managesProduction || !prod)
                        ? [{ label: "Remove", danger: true, run: () => setGone(e) }]
                        : []),
                    ]}
                  />
                </li>
              );
            })}
          </ul>
          <div className="flex flex-wrap items-center gap-2 [&_[data-slot=input]]:max-w-xs">
            <Input
              value={draft}
              onChange={(e) => setDraft(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter") {
                  e.preventDefault();
                  add();
                }
              }}
              aria-label="New environment name"
              placeholder="preview"
              autoComplete="off"
              spellCheck={false}
            />
            <Button variant="outline" size="sm" type="button" onClick={add}>
              Add environment
            </Button>
          </div>
        </Card>
      </div>
      {limiting && (
        <EnvironmentLimits
          p={p}
          env={limiting}
          onSaved={() => redraw((n) => n + 1)}
          onClose={() => setLimiting(null)}
        />
      )}
      {routing && Approvers && <Approvers project={p.id} env={routing} onClose={() => setRouting(null)} />}
      {untag && (
        <ConfirmDialog
          open
          title={`Remove the production tag from ${untag}?`}
          confirmLabel="Remove tag"
          onClose={() => setUntag(null)}
          onConfirm={() => tag(untag, false)}
        >
          It stops being marked as production, and members and their agents can then use and change its secrets without
          production access.
        </ConfirmDialog>
      )}
      {gone && (
        <ConfirmDialog
          open
          danger
          title={`Remove ${gone}?`}
          confirmLabel={`Remove ${gone}`}
          onClose={() => setGone(null)}
          onConfirm={() => remove(gone)}
        >
          Removing {gone} deletes every secret in it and the access agents have to them.
        </ConfirmDialog>
      )}
    </Wrap>
  );
}

/** What agents may do without asking with the secrets of one environment, now and those connected later. */
function EnvironmentLimits({
  p,
  env,
  onSaved,
  onClose,
}: {
  p: seed.Project;
  env: string;
  onSaved: () => void;
  onClose: () => void;
}) {
  const now = p.agentLimits?.[env];
  const [identities, setIdentities] = useState(now?.agentIdentities ?? true);
  return (
    <LimitsModal
      title={`Limit what agents can do in ${env}`}
      about="The strictest limit on an agent wins."
      logo={<Bot />}
      limits={now?.limits ?? null}
      onSave={(limits) =>
        new Promise((done, failed) =>
          write(
            (r) => r.setEnvironmentLimits(p.id, env, limits, identities),
            () => {
              seed.moveLimits(p, env);
              if (limits) p.agentLimits = { ...p.agentLimits, [env]: { limits, agentIdentities: identities } };
              onSaved();
              toast.success(limits ? `Agent limits saved for ${env}` : `Agent limits removed from ${env}`);
              done();
            },
            (message) => failed(new Error(message)),
          ),
        )
      }
      onClose={onClose}
      more={{
        name: "Agents",
        body: (
          <>
            <label className="flex items-start justify-between gap-4 text-[13px]">
              <span className="grid gap-0.5">
                <span className="font-semibold">Apply to agent identities</span>
                <span className="text-muted-foreground">
                  CI jobs and servers wait too, until someone approves their call. Off: only users' agents are limited.
                </span>
              </span>
              <Switch aria-label="Apply to agent identities" checked={identities} onCheckedChange={setIdentities} />
            </label>
            <p className="m-0 text-[13px] text-muted-foreground">
              These limits apply to every agent that uses this environment's secrets. Users can't approve past them for
              their own agents: an owner or admin does{paid.pages["environments/approvers"] ? ", or its approvers" : ""}
              .
            </p>
          </>
        ),
      }}
    />
  );
}

/**
 * The project's Access > Production access tab: who may use and change its production secrets beyond its managers.
 * It used to sit under the project's environments, apart from the other ways people get into the project.
 */
export function ProjectProductionAccess({ p }: { p: seed.Project }) {
  const [access, setAccess] = useState<AccessList | null>(null);
  useEffect(() => {
    if (!seed.live.on) return;
    write(
      (r) => r.productionAccess(p.id),
      (l) => l && setAccess(l),
      () => setAccess({ canManage: false, items: [] }),
    );
  }, [p.id]);
  return (
    <section>
      <Head title="Production access" />
      {p.prod.length > 0 ? (
        <ProductionAccess p={p} list={access} setList={setAccess} />
      ) : (
        <EmptyState kind="first-use" title={`${p.id} has no production environment`}>
          Tag an environment as production in the project's settings, and production access is given here.
        </EmptyState>
      )}
    </section>
  );
}

/**
 * Who may use and change this project's production secrets beyond its managers (GP-1, GP-2). Workspace owners and
 * admins and the project's admins always can, and only they give or remove access. A person's access applies to all
 * of their agents.
 */
type AccessList = { canManage: boolean; items: seed.ProductionGrant[] };

function ProductionAccess({
  p,
  list,
  setList,
}: {
  p: seed.Project;
  list: AccessList | null;
  setList: (l: AccessList) => void;
}) {
  const protecting = seed.policies.items.find((x) => x.policy === "protect_production")?.enabled ?? true;
  const [pick, setPick] = useState("");
  const holders = new Set(list?.items.map((a) => a.who) ?? []);
  // Members only: owners and admins already reach production.
  const candidates = seed.members.filter((m) => m.role === "Member" && m.email && !holders.has(m.email));
  const give = () =>
    pick &&
    write(
      (r) => r.giveProductionAccess(p.id, pick),
      (l) => {
        if (l) setList(l);
        toast.success(`${pick} has production access on ${p.id}`);
        setPick("");
      },
      warn,
    );
  const remove = (a: seed.ProductionGrant) =>
    write(
      (r) => r.removeProductionAccess(p.id, a.id),
      (l) => {
        if (l) setList(l);
        toast.success(`Removed ${a.who}'s production access`);
      },
      warn,
    );
  return (
    // Its tab already names it, so the card carries no heading of its own.
    <Card variant="panel" className="panel form" role="region" aria-label="Production access">
      <p className="muted mt-0">
        {protecting
          ? `Workspace owners and admins and ${p.id}'s admins use and change production secrets. Anyone else needs production access, and it applies to all of their agents.`
          : "Protect production is off for this workspace (Agent Gateway settings): everyone who can use this project's secrets reaches production too."}
      </p>
      {!seed.live.on ? (
        <p className="muted">Connect a workspace to give production access.</p>
      ) : !list ? null : (
        <>
          {list.items.length === 0 ? (
            <p className="muted">Nobody beyond the managers.</p>
          ) : (
            <ul className="plain my-4 flex flex-col gap-2.5 [&>li]:flex [&>li]:items-center [&>li]:gap-2.5">
              {list.items.map((a) => (
                <li key={a.id}>
                  <span>{a.group ? `Group ${a.who}` : a.who}</span>
                  {a.expires && <Badge variant="outline">ends {inTime(a.expires)}</Badge>}
                  <span className="ml-auto" />
                  {list.canManage && (
                    <RowActions
                      name={a.who}
                      actions={[{ label: "Remove production access", danger: true, run: () => remove(a) }]}
                    />
                  )}
                </li>
              ))}
            </ul>
          )}
          {list.canManage && candidates.length > 0 && (
            <div className="flex flex-wrap items-center gap-2">
              <Select value={pick} onValueChange={setPick}>
                <SelectTrigger aria-label="Member" className="w-64">
                  <SelectValue placeholder="Choose a member" />
                </SelectTrigger>
                <SelectContent>
                  {candidates.map((m) => (
                    <SelectItem key={m.email} value={m.email}>
                      {m.email}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
              <Button variant="outline" size="sm" type="button" disabled={!pick} onClick={give}>
                Give production access
              </Button>
            </div>
          )}
        </>
      )}
    </Card>
  );
}
