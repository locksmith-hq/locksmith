// Integrations (its own sidebar item, under Notifications) on a real workspace: every project's connections to other systems in one list. A
// connection belongs to its project (its sign-in secret is one of the project's secrets), so it is made and changed on
// that project's Syncs page; this page shows them all and links there. Projects the viewer does not manage are left
// out: the API refuses their connections. A connection shared with other projects is listed once, under its own
// project, and Share sets the list. A connection an owner or admin makes is for every project of the workspace, those
// made later included, and reads "All projects". Each row shows whether its sign-in last worked, with Check now.
import { Badge } from "@locksmith-hq/ui/badge";
import { Button } from "@locksmith-hq/ui/button";
import { EmptyState } from "@locksmith-hq/ui/empty-state";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@locksmith-hq/ui/table";
import type { Connection, IntegrationProvider } from "@locksmith/control-plane-client";
import { useEffect, useState } from "react";
import { toast } from "sonner";
import { CheckNow, HealthBadge } from "../ConnectionHealth";
import { ShareConnection } from "../ShareConnection";
import { projects } from "../data";
import { can } from "../permissions";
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

/** A connection with its own project's name (`project`) and the names of the projects it is shared with. */
type Row = Connection & { project: string; sharedNames: string[] };

/** One row per connection, though a shared one is listed by every project it serves. */
const rowsOf = (lists: { project: string; items: Connection[] }[]): Row[] => {
  const byId = new Map<string, Row>();
  for (const l of lists)
    for (const c of l.items) {
      if (byId.has(c.id)) continue;
      byId.set(c.id, withNames(c, l.project));
    }
  return [...byId.values()].sort((a, b) => a.project.localeCompare(b.project) || a.name.localeCompare(b.name));
};

const withNames = (c: Connection, listedIn: string): Row => ({
  ...c,
  project: projectNameOf(c.project_id) ?? listedIn,
  sharedNames: (c.shared_with ?? []).map((id) => projectNameOf(id) ?? "a project you cannot open"),
});

/** A workspace owner or admin: connects every project at once, and opens or closes a connection to all of them. */
const workspaceAdmin = () => can("connections.manage");

/** The settings of a connection that are addresses (a self-managed instance), shown under its name. */
const urls = (c: Connection) => Object.values(c.config).filter((v) => /^https?:\/\//.test(v));

export function LiveIntegrations() {
  const [rows, setRows] = useState<Row[]>([]);
  const [providers, setProviders] = useState<IntegrationProvider[]>([]);
  const [loaded, setLoaded] = useState(false);
  const [managed, setManaged] = useState<string[]>([]);
  // Set when the API refused a project's connections (403): the viewer is not that project's admin.
  const [refused, setRefused] = useState(false);
  const [adding, setAdding] = useState(false);
  // The connection just made: its sync is set up next, in the same flow.
  const [syncTo, setSyncTo] = useState<Row>();
  const [sharing, setSharing] = useState<Row>();

  useEffect(() => {
    let live = true;
    const each = projects.map((p) =>
      send((r) => r.listConnections(p.id)).then(
        (cs) => ({ project: p.id, items: cs ?? [] }),
        (e: unknown) => {
          if ((e as { status?: number } | null)?.status === 403) setRefused(true);
          return null;
        },
      ),
    );
    Promise.all([send((r) => r.listIntegrationProviders()).catch(() => []), Promise.all(each)]).then(([pr, lists]) => {
      if (!live) return;
      setProviders(pr ?? []);
      const mine = lists.filter((l): l is { project: string; items: Connection[] } => l !== null);
      setManaged(mine.map((l) => l.project));
      setRows(rowsOf(mine));
      setLoaded(true);
    });
    return () => {
      live = false;
    };
  }, []);

  const providerName = (id: string) => providers.find((x) => x.id === id)?.name ?? id;
  const admin = workspaceAdmin();
  const first = managed[0];

  return (
    <section>
      <Head title="Integrations">
        {first && (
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
              const row = withNames(c, project);
              setRows((rs) =>
                [...rs, row].sort((a, b) => a.project.localeCompare(b.project) || a.name.localeCompare(b.name)),
              );
              setSyncTo(row);
            }
          }}
        />
      )}
      {syncTo && (
        <SyncModal
          project={syncTo.project}
          connections={[syncTo]}
          providers={providers}
          connectionId={syncTo.id}
          fresh
          onClose={() => setSyncTo(undefined)}
          onMade={(y) => {
            setRows((rs) => rs.map((c) => (c.id === y.connection_id ? { ...c, syncs: c.syncs + 1 } : c)));
            setSyncTo(undefined);
            // Its first run starts now, as on the project's Syncs page.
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
      {loaded && managed.length === 0 && refused ? (
        // The API refused every project's connections: say so, never "none yet", which would read as a fact.
        <EmptyState kind="no-access" size="compact" title="Only a project's admins see its connections">
          Ask an admin of the project to add you as one, or to make the connection on the project's Syncs page.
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
                    <span>{c.all_projects ? "All projects" : c.project}</span>
                    {!c.all_projects && c.sharedNames.length > 0 && (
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
                          setRows((rs) =>
                            rs.map((x) => (x.id === got.id ? { ...got, sharedNames: x.sharedNames } : x)),
                          );
                          toast(got.status === "ok" ? `${got.name} signed in` : `${got.name}: sign-in failing`);
                        }}
                        onError={(m) => toast.error(m)}
                      />
                    )}
                    {((managed.includes(c.project) && managed.length > 1) || admin) && (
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
                    <Button variant="outline" size="sm" asChild>
                      <a href={`#/secrets/${c.project}/syncs`} aria-label={`Open ${c.name} in ${c.project}'s syncs`}>
                        Open syncs
                      </a>
                    </Button>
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
