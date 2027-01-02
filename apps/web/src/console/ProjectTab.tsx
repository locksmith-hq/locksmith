// A project's tabs: its members, settings and syncs.
import { whenShown } from "./lazy";
import { EmptyState } from "@locksmith-hq/ui/empty-state";
import { Button } from "@locksmith-hq/ui/button";
import type { GrantsDb } from "./Grants";
import { useMemo, useState } from "react";
import { Head, Icon, NOW, type PageSecrets, warn } from "./kit";
import { GiveAccess, until } from "./AgentDetail";
import { keepGiven } from "./grants-given";
import * as seed from "./data";
import { liveReady, pageFor } from "./pages";
import { opensPaid } from "./permissions";
import type { Acl, Db } from "./state";
import { Locked, useLocked } from "./plans";
import { paid } from "./paid";
import { ConfirmDialog } from "@locksmith-hq/ui/confirm-dialog";
import { write } from "./live";
import { ToggleGroup, ToggleGroupItem } from "@locksmith-hq/ui/toggle-group";
import { Input } from "@locksmith-hq/ui/input";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@locksmith-hq/ui/table";
import { RowActions } from "@locksmith-hq/ui/row-actions";

export const ProjectEnvironments = whenShown(() => import("./ProjectEnvironments").then((m) => m.ProjectEnvironments));
export const ProjectProductionAccess = whenShown(() =>
  import("./ProjectEnvironments").then((m) => m.ProjectProductionAccess),
);
export const CompareEnvironments = whenShown(() => import("./CompareEnvironments").then((m) => m.CompareEnvironments));

/** An address the console has no page for: a mistyped or old link. Says so, rather than showing another page. */
export function NotFound() {
  return (
    <section>
      <EmptyState
        kind="no-results"
        title="Page not found"
        action={
          <Button asChild variant="outline">
            <a href="#/home">Back to home</a>
          </Button>
        }
      >
        This address has no page. The link may be mistyped or out of date.
      </EmptyState>
    </section>
  );
}

/** A project's page that lives in its own module: with the list of secrets, and Give access over it when it asks. */
export function ProjectTab({ db, project, tab, sub }: { db: GrantsDb; project: string; tab: string; sub?: string }) {
  const [giving, setGiving] = useState<string | null>(null);
  const { setSecrets, say } = db;
  const secrets = useMemo<PageSecrets>(
    () => ({
      add: (s) =>
        setSecrets((ss) =>
          ss.some((x) => x.id === s.id)
            ? ss
            : [
                {
                  ...s,
                  project,
                  version: 1,
                  updated: NOW,
                  lastUsed: null,
                  grants: [],
                },
                ...ss,
              ],
        ),
      give: setGiving,
    }),
    [setSecrets, project],
  );
  return (
    <>
      <Soon id="secrets" tab={tab} project={project} sub={sub} say={say} secrets={secrets} />
      {giving && (
        <GiveAccess
          open
          db={db}
          start="agent"
          first={[`key:${giving}`]}
          onClose={() => setGiving(null)}
          onGiven={keepGiven}
        />
      )}
    </>
  );
}

export function Soon({
  id,
  tab,
  space,
  project,
  sub,
  say,
  secrets,
}: {
  id?: string;
  tab?: string;
  space?: string;
  project?: string;
  sub?: string;
  say: (note: string) => void;
  secrets?: PageSecrets;
}) {
  const p = [...seed.products, ...seed.extras].find((x) => x.id === id);
  if (!p) return <NotFound />;
  const key = space ?? p.id;
  const Page = pageFor(`${key}/${tab}`);
  // Connected to the API, a page that still runs on example data says so instead of showing made-up rows.
  const offline = !!Page && seed.live.on && !liveReady(`${key}/${tab}`);
  if (Page && opensPaid(`${key}/${tab}`) === false)
    return (
      <EmptyState kind="no-access" title="You do not have access to this page">
        Ask a workspace owner or admin for a role that opens it.
      </EmptyState>
    );
  if (Page && !offline) return <Page project={project} sub={sub} say={say} secrets={secrets} />;
  const item = seed.spaces[key]?.find(([t]) => t === tab);
  if (tab && !item && !Page) return <NotFound />;
  const what = item ? `The ${item[1]} page in ${p.name}` : p.name;
  return (
    <section>
      <Head title={item ? item[1] : p.name} />
      <EmptyState
        title={offline ? `${what} is not available in this release` : `${what} is planned and not available yet`}
      >
        {offline
          ? "It comes in a later release. There is nothing to set up today."
          : "There is nothing to set up today."}
      </EmptyState>
    </section>
  );
}

/**
 * A project's members and their roles. Groups and project roles are Team features and paid code, so the page comes
 * from a paid build (`paid.pages["projects/members"]`); without it, or on a plan without the feature, it is locked.
 */
export function ProjectMembers({ acl, id }: { acl: Acl; id: string }) {
  const locked = useLocked("groups");
  const Page = paid.pages["projects/members"];
  if (!locked && Page) return <Page acl={acl} id={id} />;
  return (
    <section>
      <Head title="Members" />
      <Locked feature="groups" />
    </section>
  );
}

export function ProjectAccess({ db, id }: { db: Db; id: string }) {
  const all = db.secrets.filter((s) => s.project === id).flatMap((s) => s.grants.map((g) => ({ s, g })));
  // One environment at a time, or all, and a search by agent or secret: a project can hold many grants.
  const envs = seed.projects.find((p) => p.id === id)?.envs ?? [...new Set(all.map((r) => r.s.env))];
  const [env, setEnv] = useState("All");
  const [q, setQ] = useState("");
  const found = all.filter((r) => `${r.g.agent} ${r.s.name}`.toLowerCase().includes(q.trim().toLowerCase()));
  const rows = found.filter((r) => env === "All" || r.s.env === env);
  // The grant whose revoke waits for its confirmation (UX review M6: no red link in the row).
  const [revoking, setRevoking] = useState<(typeof rows)[number] | null>(null);
  return (
    <section>
      <Head title="Access" />
      {revoking && (
        <ConfirmDialog
          danger
          open
          onClose={() => setRevoking(null)}
          title={`Revoke ${revoking.g.agent}'s access to ${revoking.s.name}?`}
          confirmLabel="Revoke"
          onConfirm={() => {
            const { s, g } = revoking;
            setRevoking(null);
            write(
              (r) => r.revoke(s.id, g.agent),
              () =>
                db.setSecrets((ss) =>
                  ss.map((x) => (x.id === s.id ? { ...x, grants: x.grants.filter((y) => y !== g) } : x)),
                ),
              warn,
            );
          }}
        >
          {revoking.g.agent} can no longer use {revoking.s.name} in {revoking.s.env}. Its live sessions keep what they
          already read until they end.
        </ConfirmDialog>
      )}
      {all.length > 0 && (
        <div className="mb-4 flex flex-wrap items-center gap-4">
          <ToggleGroup type="single" value={env} aria-label="Environment">
            {["All", ...envs].map((e) => (
              <ToggleGroupItem key={e} size="sm" value={e} onClick={() => setEnv(e)}>
                {e}
                <span className="n">{e === "All" ? found.length : found.filter((r) => r.s.env === e).length}</span>
              </ToggleGroupItem>
            ))}
          </ToggleGroup>
          <label className="relative flex items-center [&_svg]:absolute [&_svg]:left-3 [&_svg]:text-muted-foreground [&_svg]:pointer-events-none [&_[data-slot=input]]:w-80 [&_[data-slot=input]]:pl-9 max-[860px]:[&_[data-slot=input]]:w-full">
            <span className="sr-only">Find an agent or secret</span>
            <Icon name="search" />
            <Input
              type="search"
              placeholder="Find an agent or secret"
              value={q}
              onChange={(e) => setQ(e.target.value)}
            />
          </label>
        </div>
      )}
      {all.length === 0 ? (
        <EmptyState title="No agent has access yet">Grant an agent access to a secret in this project.</EmptyState>
      ) : rows.length === 0 ? (
        <EmptyState
          kind="no-results"
          title="No access matches these filters"
          action={
            <Button
              variant="outline"
              size="sm"
              type="button"
              onClick={() => {
                setEnv("All");
                setQ("");
              }}
            >
              Clear filters
            </Button>
          }
        />
      ) : (
        <div className="table-wrap">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Agent</TableHead>
                <TableHead>Secret</TableHead>
                <TableHead>Environment</TableHead>
                <TableHead>Expires</TableHead>
                <TableHead className="w-12">
                  <span className="sr-only">Actions</span>
                </TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {rows.map(({ s, g }) => (
                <TableRow key={s.id + g.agent}>
                  <TableCell className="strong">{g.agent}</TableCell>
                  <TableCell className="mono">{s.name}</TableCell>
                  <TableCell className={seed.isProd(s.project, s.env) ? "text-(--warning-text)" : undefined}>
                    {s.env}
                  </TableCell>
                  <TableCell className="text-muted-foreground">{until(g.expires)}</TableCell>
                  <TableCell className="text-right">
                    <RowActions
                      name={`${g.agent} on ${s.name} in ${s.env}`}
                      actions={[
                        {
                          label: "Revoke",
                          run: () => setRevoking({ s, g }),
                          danger: true,
                        },
                      ]}
                    />
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </div>
      )}
    </section>
  );
}
