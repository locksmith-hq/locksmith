// Who uses keys.
import { Crumbs, Empty, Head, Icon, When, plural, type PageProps } from "../../kit";
import { CLIENTS, Failed, KEYS, Refused, keyHref, type LiveKey, useAccess, useUses } from "./parts";
import { AccessGrid, HazardPanel, ListFilters, NoMatch, type GridRow, useListFilter, usePaging } from "../kms-parts";
import { agentNames, refName, send } from "../../live";
import { clientColumns, clientFilters, clientHref, filterClients } from "../kms-view";
import { DataTable, type DataTableRow } from "@locksmith-hq/ui/data-table";
import { Badge } from "@locksmith-hq/ui/badge";
import { Button } from "@locksmith-hq/ui/button";
import { useEffect, useState } from "react";
import { USAGE_LABEL, kmsLogFrom, opLabel, orderOps, specInfo, type LogRow, type Usage } from "../kms-live-data";
import { setGrant } from "./KeyDetail";
import { Card } from "@locksmith-hq/ui/card";
import { Facts } from "@locksmith-hq/ui/facts";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@locksmith-hq/ui/table";
import { SettingRow } from "@locksmith-hq/ui/setting-row";
import { ConfirmDialog } from "@locksmith-hq/ui/confirm-dialog";

/** The workspace's agents, how many keys each may use and when each last used one. Names open the agent. */
export function LiveClients({ say, sub }: PageProps) {
  const access = useAccess();
  const uses = useUses();
  const f = useListFilter();
  const names = [...new Set([...agentNames(), ...access.grants.map((g) => g.agent)])].sort();
  const count = (a: string) => access.grants.filter((g) => g.agent === a && g.operations.length).length;
  const all = names.map((name) => ({ name, kind: "Agent", keys: count(name) }));
  const shown = filterClients(all, f.q, f.picks);
  const { view, pager } = usePaging(shown, JSON.stringify([f.q, f.picks]), "agent");
  if (sub) return <LiveClientDetail name={decodeURIComponent(sub)} say={say} access={access} />;
  if (access.denied)
    return (
      <Refused title="Clients">
        <b>Only the project&apos;s admins manage who may use a key.</b> Workspace owners and admins can too.
      </Refused>
    );
  const rows: DataTableRow[] = view.rows.map((c) => ({
    id: c.name,
    name: (
      <div className="kms-client-cell">
        <span className="pic">
          <Icon name="s_spark" />
        </span>
        <a className="mono kms-name" href={clientHref(c.name)}>
          {c.name}
        </a>
      </div>
    ),
    kind: <Badge variant="secondary">Agent</Badge>,
    keys: c.keys ? plural(c.keys, "key") : <span className="text-muted-foreground">No keys</span>,
    used: <span className="text-muted-foreground">{uses.lastBy(c.name)}</span>,
    edit: (
      <Button asChild variant="outline" size="sm">
        <a href={clientHref(c.name)}>Edit access</a>
      </Button>
    ),
  }));
  return (
    <section className="kms-page">
      <Head title="Clients">
        <Button asChild variant="outline">
          <a href="#/access/agents">
            <Icon name="plus" />
            Add an agent
          </a>
        </Button>
      </Head>
      {access.loaded && names.length > 0 && (
        <ListFilters state={f} filters={clientFilters(all)} label="Search agents" placeholder="Agent name" />
      )}
      <Failed message={access.failed} />
      {!access.loaded ? null : names.length === 0 ? (
        <Empty icon="s_terminal">No agents yet. Add one in Agents, then choose which keys it may use.</Empty>
      ) : shown.length === 0 ? (
        <NoMatch what="agent" onClear={f.clear} />
      ) : (
        <>
          <div className="table-wrap">
            <DataTable columns={clientColumns("Agent")} rows={rows} />
          </div>
          {pager}
        </>
      )}
    </section>
  );
}

/** One agent: what it may do with each key, what it was refused lately, and taking all its key access away. */
function LiveClientDetail({
  name,
  say,
  access,
}: {
  name: string;
  say: (n: string) => void;
  access: ReturnType<typeof useAccess>;
}) {
  const [busy, setBusy] = useState("");
  const [removing, setRemoving] = useState(false);
  const [refused, setRefused] = useState<LogRow[]>([]);
  const { keys, grants, setGrants } = access;
  useEffect(() => {
    send((r) => r.kmsEvents(null, ["kms.used"])).then(
      (p) =>
        setRefused(
          kmsLogFrom(p?.events ?? [], { key: (id) => keys.find((k) => k.id === id)?.name ?? "", ref: refName })
            .filter((x) => x.who === name && x.result !== "ok")
            .slice(0, 8),
        ),
      () => setRefused([]),
    );
  }, [name, keys]);
  if (access.denied)
    return (
      <Refused title={name}>
        <b>Only the project&apos;s admins manage who may use a key.</b> Workspace owners and admins can too.
      </Refused>
    );
  if (access.loaded && !agentNames().includes(name) && !grants.some((g) => g.agent === name))
    return (
      <section>
        <Crumbs trail={[["Clients", CLIENTS], [name]]} />
        <Head title={`No agent named ${name}`}>
          <Button asChild>
            <a href={CLIENTS}>Back to clients</a>
          </Button>
        </Head>
      </section>
    );
  const mine = grants.filter((g) => g.agent === name);
  const live = keys.filter((k) => k.state !== "pending_deletion");
  const cols = orderOps(live.flatMap((k) => k.operations));
  const update = (key: LiveKey, ops: string[], note: string) => {
    const g = mine.find((x) => x.key_id === key.id);
    setBusy(key.id);
    setGrant(key.id, name, g, ops).then(
      (made) => {
        setBusy("");
        if (made === undefined) return;
        setGrants((list) => [
          ...list.filter((x) => !(x.agent === name && x.key_id === key.id)),
          ...(made ? [made] : []),
        ]);
        say(note);
      },
      (e: Error) => {
        setBusy("");
        say(e.message);
      },
    );
  };
  const removeAll = () => {
    setBusy("all");
    return Promise.all(mine.map((g) => send((r) => r.removeKmsGrant(g.key_id, g.id)))).then(
      () => {
        setBusy("");
        setRemoving(false);
        setGrants((list) => list.filter((x) => x.agent !== name));
        say(`Removed ${name}'s access to every key`);
      },
      (e: Error) => {
        setBusy("");
        say(e.message);
      },
    );
  };
  const keyOf = (id: string) => keys.find((k) => k.id === id);
  const grid: GridRow[] = live.map((k) => {
    const g = mine.find((x) => x.key_id === k.id);
    return {
      id: k.id,
      label: (
        <>
          <a className="mono" href={keyHref(k.id)}>
            {k.name}
          </a>
          {k.state !== "enabled" && <span className="text-muted-foreground"> (disabled)</span>}
        </>
      ),
      search: `${k.name} ${k.project} ${specInfo(k.spec).name}`,
      supports: k.operations,
      granted: g?.operations ?? [],
      naTitle: `${k.name} is for ${USAGE_LABEL[k.usage as Usage]?.toLowerCase() ?? k.usage}`,
      busy: busy === k.id || busy === "all",
      aria: (o) => `${name} may ${opLabel(o).toLowerCase()} with ${k.name}`,
    };
  });
  return (
    <section className="kms-page kms-stack">
      <div>
        <Crumbs trail={[["Clients", CLIENTS], [name]]} />
        <Head title={name} />
      </div>
      <Card variant="panel" className="panel block kms-about">
        <h2>About</h2>
        <Facts
          items={[
            { label: "Kind", value: <Badge variant="secondary">Agent</Badge> },
            { label: "Keys it may use", value: mine.length ? plural(mine.length, "key") : "None" },
            { label: "Refused lately", value: String(refused.length) },
          ]}
        />
      </Card>
      <Card variant="panel" className="panel block">
        <h2>What it may do</h2>
        <p className="text-muted-foreground">Tick an operation to allow it. This is the same setting as on each key.</p>
        {live.length === 0 ? (
          <Empty icon="lock">
            No keys yet. <a href={KEYS}>Create a key</a> first.
          </Empty>
        ) : (
          <AccessGrid
            rows={grid}
            cols={cols}
            head="Key"
            caption={`Operations ${name} may do, per key`}
            noun="key"
            onToggle={(r, o, on) => {
              const k = keyOf(r.id)!;
              update(
                k,
                orderOps(on ? [...r.granted, o] : r.granted.filter((x) => x !== o), k.operations),
                `${on ? "Allowed" : "Stopped"} ${opLabel(o).toLowerCase()} on ${k.name} for ${name}`,
              );
            }}
          />
        )}
      </Card>
      <Card variant="panel" className="panel block" role="region" aria-labelledby="kms-refused">
        <h2 id="kms-refused">Refused requests</h2>
        {refused.length === 0 ? (
          <Empty icon="shield">No recent requests from {name} were refused.</Empty>
        ) : (
          <div className="table-wrap">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Time</TableHead>
                  <TableHead>Request</TableHead>
                  <TableHead>Reason</TableHead>
                  <TableHead>Fix</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {refused.map((x) => {
                  const k = keyOf(x.keyId);
                  const g = mine.find((y) => y.key_id === x.keyId);
                  const fixable =
                    k &&
                    x.op &&
                    k.operations.includes(x.op) &&
                    k.state !== "pending_deletion" &&
                    !g?.operations.includes(x.op);
                  return (
                    <TableRow key={x.id}>
                      <TableCell className="text-muted-foreground">
                        <When at={x.at} />
                      </TableCell>
                      <TableCell>
                        {x.action}{" "}
                        {k ? (
                          <a className="mono" href={keyHref(k.id)}>
                            {k.name}
                          </a>
                        ) : (
                          <span className="mono">{x.keyId}</span>
                        )}
                      </TableCell>
                      <TableCell>
                        {x.result === "error" ? "Failed: " : ""}
                        {x.why}
                      </TableCell>
                      <TableCell>
                        {fixable ? (
                          <Button
                            variant="outline"
                            size="sm"
                            type="button"
                            disabled={!!busy}
                            onClick={() =>
                              update(
                                k,
                                orderOps([...(g?.operations ?? []), x.op!], k.operations),
                                `Allowed ${opLabel(x.op!).toLowerCase()} on ${k.name} for ${name}`,
                              )
                            }
                          >
                            Allow {opLabel(x.op!).toLowerCase()} on {k.name}
                          </Button>
                        ) : (
                          <span className="text-muted-foreground">—</span>
                        )}
                      </TableCell>
                    </TableRow>
                  );
                })}
              </TableBody>
            </Table>
          </div>
        )}
      </Card>
      {mine.length > 0 && (
        <HazardPanel title="Remove">
          <SettingRow
            title="Remove key access"
            about="Takes away every key this agent may use. Past activity stays in the log."
          >
            <Button
              variant="outline"
              size="sm"
              className="text-(--destructive-text)"
              type="button"
              onClick={() => setRemoving(true)}
            >
              Remove access to every key
            </Button>
          </SettingRow>
          <ConfirmDialog
            danger
            open={removing}
            onClose={() => setRemoving(false)}
            onConfirm={removeAll}
            title={`Remove ${name}'s key access?`}
            confirmLabel="Remove access"
          >
            {name} loses access to {plural(mine.length, "key")} right away. The agent itself stays.
          </ConfirmDialog>
        </HazardPanel>
      )}
    </section>
  );
}
