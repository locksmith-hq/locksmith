// The first tab of a project's page (#/projects/<project>): what the project is, its numbers, and its environments,
// each opening its secrets. Everything here comes from what the console already loaded, so the tab asks for nothing.
import { useState } from "react";
import { Badge } from "@locksmith-hq/ui/badge";
import { Button } from "@locksmith-hq/ui/button";
import { EmptyState } from "@locksmith-hq/ui/empty-state";
import { Stat } from "@locksmith-hq/ui/stat";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@locksmith-hq/ui/table";
import { InlineEdit } from "@locksmith-hq/ui/inline-edit";
import * as seed from "./data";
import { When, plural } from "./kit";
import { send } from "./live";
import { part } from "./page-key";
import { managesProject } from "./permissions";

/** The agents that can use at least one of these secrets. */
const agentsOn = (secrets: seed.Secret[]) => new Set(secrets.flatMap((s) => s.grants.map((g) => g.agent))).size;

export function ProjectOverview({
  p,
  secrets,
  sessions,
}: {
  p: seed.Project;
  secrets: seed.Secret[];
  /** How many agent sessions are open on the project now. */
  sessions: number;
}) {
  const own = seed.counted(secrets).filter((s) => s.project === p.id);
  const base = `#/secrets/${part(p.id)}`;
  const [about, setAbout] = useState(p.description);
  return (
    <section>
      {/* The tab names the page already, so what the project is takes the title's place beside the action. */}
      <div className="mb-6 flex flex-wrap items-center gap-4">
        {/* A description of several lines is edited in Settings: this field has one. */}
        {managesProject(p.id) && !about.includes("\n") ? (
          <InlineEdit
            className="min-w-0 flex-1 [&_button>span]:whitespace-normal"
            label="Description"
            value={about}
            onSave={async (description) => {
              await send((r) => r.saveProject(p.id, { description }));
              p.description = description;
              setAbout(description);
            }}
          />
        ) : (
          <p className="m-0 min-w-0 flex-1 text-muted-foreground">{about}</p>
        )}
        <Button asChild>
          <a href={base}>Open secrets</a>
        </Button>
      </div>
      <div className="mb-8 grid grid-cols-[repeat(auto-fit,minmax(180px,1fr))] gap-4">
        <Stat label="Secrets" value={own.length} note={`in ${plural(p.envs.length, "environment")}`} />
        <Stat label="Agents with access" value={agentsOn(own)} note="to at least one secret" />
        <Stat label="Live sessions" value={sessions} note="agents working now" />
      </div>
      <h2 className="mt-0 mb-3 text-base font-semibold">Environments</h2>
      {p.envs.length === 0 ? (
        <EmptyState
          size="compact"
          title={`${p.id} has no environments yet`}
          action={
            <Button asChild variant="outline">
              <a href={`#/projects/${part(p.id)}/settings`}>Add an environment</a>
            </Button>
          }
        >
          A secret lives in an environment, such as development or production.
        </EmptyState>
      ) : (
        <Table aria-label="Environments">
          <TableHeader>
            <TableRow>
              <TableHead>Environment</TableHead>
              <TableHead>Secrets</TableHead>
              <TableHead>Agents</TableHead>
              <TableHead>Last change</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {p.envs.map((e) => {
              const rows = own.filter((s) => s.env === e);
              const changed = Math.max(0, ...rows.map((s) => s.updated));
              return (
                <TableRow key={e}>
                  <TableCell>
                    <span className="flex items-center gap-2.5">
                      <a className="mono ls-link wrap-anywhere" href={`${base}/secrets/${part(e)}`}>
                        {e}
                      </a>
                      {p.prod.includes(e) && <Badge className="tag-prod">Production</Badge>}
                    </span>
                  </TableCell>
                  <TableCell>{rows.length}</TableCell>
                  <TableCell>{agentsOn(rows)}</TableCell>
                  <TableCell className="text-muted-foreground">{changed ? <When at={changed} /> : "Never"}</TableCell>
                </TableRow>
              );
            })}
          </TableBody>
        </Table>
      )}
    </section>
  );
}
