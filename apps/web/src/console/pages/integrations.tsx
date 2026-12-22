// Integrations (its own sidebar item, under Notifications) on a real workspace: its connections to other systems in one
// list. One that an owner or admin makes belongs to the workspace: it needs no project, serves every project, those made
// later included, and is shared, checked and removed here. One that a project's admin makes belongs to that project and
// links to its Integrations tab. Projects the viewer does not manage are left out: the API refuses their connections. A
// connection shared with other projects is listed once, and Share sets the list. Each row shows whether its sign-in
// last worked, with Check now.
import { Alert, AlertDescription } from "@locksmith-hq/ui/alert";
import { Badge } from "@locksmith-hq/ui/badge";
import { Button } from "@locksmith-hq/ui/button";
import { ConfirmDialog } from "@locksmith-hq/ui/confirm-dialog";
import { EmptyState } from "@locksmith-hq/ui/empty-state";
import { RowActions } from "@locksmith-hq/ui/row-actions";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@locksmith-hq/ui/table";
import type { Connection, IntegrationProvider } from "@locksmith/control-plane-client";
import { useEffect, useState } from "react";
import { toast } from "sonner";
import { CheckNow, HealthBadge } from "../ConnectionHealth";
import { ShareConnection } from "../ShareConnection";
import { projects } from "../data";
import { part } from "../page-key";
import { can, managesProject } from "../permissions";
import { projectNameOf, send } from "../live";
import { AddConnection } from "../AddConnection";
import { SyncModal } from "./syncs";
import { Empty, Head, Icon, plural, type IconName } from "../kit";
import { AgentLogo, agentLogoFor, isAgentLogo } from "@locksmith-hq/ui/agent-logo";
import { BrandIcon } from "@locksmith-hq/ui/brand-icon";
import { providerIcon } from "@locksmith/integrations";
import { SLACK_MARK } from "../brandMarks";

/**
 * The tile at the start of a connection's row: the company's own mark when the kit carries one (a sync provider, or
 * an AI tool such as Claude Code or Codex), else a plain icon of what the system is. Decorative: the row names it.
 */
export function ConnectionMark({ provider, icon }: { provider: string; icon: IconName }) {
  const brand = providerIcon(provider);
  const agent = agentLogoFor(provider);
  if (isAgentLogo(agent)) return <AgentLogo logo={agent} size={32} className="rounded-[9px]" />;
  return (
    <span
      aria-hidden="true"
      className="grid size-8 flex-none place-items-center rounded-[9px] border border-border bg-card text-muted-foreground"
    >
      {brand ? (
        <BrandIcon svg={brand.svg} mono={brand.mono} size={18} className="text-foreground" />
      ) : provider === "Slack" ? (
        <BrandIcon svg={SLACK_MARK} size={18} />
      ) : (
        <Icon name={icon} />
      )}
    </span>
  );
}

/** A connection with its own project's name (none: it is the workspace's) and those of the projects it is shared with. */
type Row = Connection & { project?: string; sharedNames: string[] };

const byPlace = (a: Row, b: Row) => (a.project ?? "").localeCompare(b.project ?? "") || a.name.localeCompare(b.name);

/** One row per connection, though a shared one is listed by every project it serves. */
const rowsOf = (lists: { project?: string; items: Connection[] }[]): Row[] => {
  const byId = new Map<string, Row>();
  for (const l of lists)
    for (const c of l.items) {
      if (byId.has(c.id)) continue;
      byId.set(c.id, withNames(c, l.project));
    }
  return [...byId.values()].sort(byPlace);
};

const withNames = (c: Connection, listedIn?: string): Row => ({
  ...c,
  project: c.project_id ? (projectNameOf(c.project_id) ?? listedIn) : undefined,
  sharedNames: (c.shared_with ?? []).map((id) => projectNameOf(id) ?? "a project you cannot open"),
});

/** A workspace owner or admin: connects the workspace itself, and manages the connections that belong to it. */
const workspaceAdmin = () => can("connections.manage");

/** The settings of a connection that are addresses (a self-managed instance), shown under its name. */
const urls = (c: Connection) => Object.values(c.config).filter((v) => /^https?:\/\//.test(v));

export function LiveIntegrations() {
  const [rows, setRows] = useState<Row[]>([]);
  const [providers, setProviders] = useState<IntegrationProvider[]>([]);
  const [loaded, setLoaded] = useState(false);
  const [managed, setManaged] = useState<string[]>([]);
  // Set when the viewer is not the admin of some project, so its connections are not shown to them.
  const [refused, setRefused] = useState(false);
  const [failed, setFailed] = useState("");
  const [adding, setAdding] = useState(false);
  // The connection a sync is being added to, and the sync's project; `fresh` right after connecting, in the same flow.
  const [syncTo, setSyncTo] = useState<{ row: Row; project: string; fresh: boolean }>();
  const [sharing, setSharing] = useState<Row>();
  const [removing, setRemoving] = useState<Row>();
  const admin = workspaceAdmin();

  useEffect(() => {
    let live = true;
    // An owner or admin manages every project and the workspace's own connections: one read lists them all.
    const all = async () => {
      const items = (await send((r) => r.listWorkspaceConnections())) ?? [];
      return { managed: projects.map((p) => p.id), rows: rowsOf([{ items }]) };
    };
    const each = async () => {
      // The API refuses the connections of a project the viewer does not manage, so those are not asked for.
      const mayRead = projects.filter((p) => managesProject(p.id));
      if (mayRead.length < projects.length) setRefused(true);
      const lists = await Promise.all(mayRead.map(one));
      const mine = lists.filter((l): l is { project: string; items: Connection[] } => l !== null);
      return { managed: mine.map((l) => l.project), rows: rowsOf(mine) };
    };
    const one = (p: { id: string }) =>
      send((r) => r.listConnections(p.id)).then(
        (cs) => ({ project: p.id, items: cs ?? [] }),
        (e: unknown) => {
          if ((e as { status?: number } | null)?.status === 403) setRefused(true);
          return null;
        },
      );
    Promise.all([
      send((r) => r.listIntegrationProviders()).catch(() => []),
      (admin ? all() : each()).catch((e: Error) => {
        if (live) setFailed(e.message);
        return { managed: [], rows: [] };
      }),
    ]).then(([pr, got]) => {
      if (!live) return;
      setProviders(pr ?? []);
      setManaged(got.managed);
      setRows(got.rows);
      setLoaded(true);
    });
    return () => {
      live = false;
    };
  }, [admin]);

  const providerName = (id: string) => providers.find((x) => x.id === id)?.name ?? id;
  /** The projects the viewer manages whose syncs may use `c`. */
  const usableIn = (c: Row) => managed.filter((p) => c.all_projects || p === c.project || c.sharedNames.includes(p));
  const addSync = (row: Row, fresh: boolean, from?: string) => {
    const project = from ?? usableIn(row)[0];
    if (project) setSyncTo({ row, project, fresh });
    // No project yet: the connection stands on its own, ready for the first one.
    else toast(`Connected ${row.name}. Every project you create can sync to it.`);
  };

  return (
    <section>
      <Head title="Integrations">
        {(admin || managed.length > 0) && (
          <Button type="button" onClick={() => setAdding(true)}>
            <Icon name="plus" />
            Add connection
          </Button>
        )}
      </Head>
      {adding && (
        <AddConnection
          providers={providers}
          projects={managed}
          workspace={admin}
          onClose={() => setAdding(false)}
          onConnect={async ({ project, body }) => {
            const c = await send((r) => r.createConnection(project, body));
            if (c) {
              const row = withNames(c, project ?? undefined);
              setRows((rs) => [...rs, row].sort(byPlace));
              addSync(row, true, project ?? undefined);
            }
          }}
        />
      )}
      {syncTo && (
        <SyncModal
          project={syncTo.project}
          projects={usableIn(syncTo.row)}
          onProject={(project) => setSyncTo({ ...syncTo, project })}
          connections={[syncTo.row]}
          providers={providers}
          connectionId={syncTo.row.id}
          fresh={syncTo.fresh}
          onClose={() => setSyncTo(undefined)}
          onMade={(y) => {
            setRows((rs) => rs.map((c) => (c.id === y.connection_id ? { ...c, syncs: c.syncs + 1 } : c)));
            setSyncTo(undefined);
            // Its first run starts now, as on the project's Integrations tab.
            send((r) => r.runSync(syncTo.project, y.id)).catch(() => {});
          }}
        />
      )}
      {sharing && (
        <ShareConnection
          connection={sharing}
          home={sharing.project}
          shared={sharing.shared_with ?? []}
          projects={managed}
          workspace={admin}
          onClose={() => setSharing(undefined)}
          onShared={(c) => {
            setRows((rs) => rs.map((x) => (x.id === c.id ? withNames(c, x.project) : x)));
            setSharing(undefined);
            toast(
              c.all_projects
                ? `Every project can use ${c.name}`
                : c.shared_with.length
                  ? `${c.name} is shared with ${plural(c.shared_with.length, "project")}`
                  : `${c.name} is no longer shared`,
            );
          }}
        />
      )}
      {removing && (
        <ConfirmDialog
          danger
          open
          onClose={() => setRemoving(undefined)}
          title={`Remove ${removing.name}?`}
          confirmLabel="Remove"
          onConfirm={() => {
            const { id } = removing;
            setRemoving(undefined);
            send((r) => r.deleteConnection(id)).then(
              () => {
                setRows((rs) => rs.filter((c) => c.id !== id));
                toast("Removed the connection");
              },
              (e: Error) => toast.error(e.message),
            );
          }}
        >
          {removing.syncs
            ? `Its ${plural(removing.syncs, "sync")} stop too. What they wrote stays there; nothing is deleted.`
            : "No sync uses it."}
        </ConfirmDialog>
      )}
      {failed && (
        <Alert variant="destructive" className="mb-4">
          <AlertDescription>{failed}</AlertDescription>
        </Alert>
      )}
      {failed ? null : loaded && managed.length === 0 && refused ? (
        // The API refused every project's connections: say so, never "none yet", which would read as a fact.
        <EmptyState kind="no-access" size="compact" title="Only a project's admins see its connections">
          Ask an admin of the project to add you as one, or to make the connection on the project's Integrations tab.
        </EmptyState>
      ) : loaded && rows.length === 0 ? (
        <Empty icon="relay">
          <b>No connections yet.</b> Add one to sync secrets to the services that run your code.
        </Empty>
      ) : (
        <Table aria-label="Connections">
          <TableHeader>
            <TableRow>
              <TableHead>Connection</TableHead>
              <TableHead>Project</TableHead>
              <TableHead>Status</TableHead>
              <TableHead>Syncs</TableHead>
              <TableHead className="text-right">
                <span className="sr-only">Actions</span>
              </TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {rows.map((c) => (
              <TableRow key={c.id}>
                <TableCell>
                  <div className="grid gap-0.5">
                    <span>
                      <span className="font-medium">{c.name}</span>{" "}
                      <Badge variant="outline">{providerName(c.provider)}</Badge>
                    </span>
                    {urls(c).length > 0 && (
                      <span className="mono text-xs text-muted-foreground">{urls(c).join(", ")}</span>
                    )}
                  </div>
                </TableCell>
                <TableCell>
                  <div className="grid gap-0.5">
                    <span>
                      {c.all_projects ? "All projects" : (c.project ?? (c.sharedNames.join(", ") || "No project yet"))}
                    </span>
                    {!c.all_projects && c.project && c.sharedNames.length > 0 && (
                      <span className="text-xs text-muted-foreground">Shared with {c.sharedNames.join(", ")}</span>
                    )}
                  </div>
                </TableCell>
                <TableCell>
                  <HealthBadge c={c} />
                </TableCell>
                <TableCell>{c.syncs ? plural(c.syncs, "sync") : "Not used yet"}</TableCell>
                <TableCell className="text-right">
                  <span className="inline-flex items-center gap-1">
                    {c.syncs > 0 && (
                      <CheckNow
                        c={c}
                        onChecked={(got) => {
                          setRows((rs) => rs.map((x) => (x.id === got.id ? { ...x, ...got } : x)));
                          toast(got.status === "ok" ? `${got.name} signed in` : `${got.name}: sign-in failing`);
                        }}
                        onError={(m) => toast.error(m)}
                      />
                    )}
                    {((c.project && managed.includes(c.project) && managed.length > 1) || admin) && (
                      <Button
                        variant="outline"
                        size="sm"
                        type="button"
                        aria-label={`Share ${c.name} with projects`}
                        onClick={() => setSharing(c)}
                      >
                        Share
                      </Button>
                    )}
                    {c.project ? (
                      <Button variant="outline" size="sm" asChild>
                        <a
                          href={`#/projects/${part(c.project)}/integrations`}
                          aria-label={`Open ${c.name} in ${c.project}'s integrations`}
                        >
                          Open syncs
                        </a>
                      </Button>
                    ) : (
                      usableIn(c).length > 0 && (
                        <Button
                          variant="outline"
                          size="sm"
                          type="button"
                          aria-label={`Add a sync to ${c.name}`}
                          onClick={() => addSync(c, false)}
                        >
                          Add sync
                        </Button>
                      )
                    )}
                    {!c.project && admin && (
                      <RowActions
                        name={c.name}
                        actions={[{ label: "Remove", run: () => setRemoving(c), danger: true }]}
                      />
                    )}
                  </span>
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      )}
    </section>
  );
}
