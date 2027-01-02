// The secrets of every project.
import type { Acl, Db } from "./state";
import { useState } from "react";
import * as seed from "./data";
import type { Secret } from "./data";
import { usePaging } from "./pages/kms-parts";
import { Head, Icon, When } from "./kit";
import { EmptyState } from "@locksmith-hq/ui/empty-state";
import { Button } from "@locksmith-hq/ui/button";
import { orgNoun } from "./runtimeSettings";
import { Input } from "@locksmith-hq/ui/input";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@locksmith-hq/ui/table";
import { part } from "./page-key";
import { Badge } from "@locksmith-hq/ui/badge";
import { Version } from "./SecretDetail";
import { RowActions } from "@locksmith-hq/ui/row-actions";
import { ShareSheet } from "./Sharing";

/** Secret Management with "All projects" in scope: every secret the viewer can see, with its project. */
export function AllSecrets({ db, acl }: { db: Db; acl: Acl }) {
  const [q, setQ] = useState("");
  const [sharing, setSharing] = useState<Secret | null>(null);
  // Sharing a saved secret is for those who manage its project (owners, admins, the project's admins).
  const canShare = (s: Secret) => acl.roleIn(s.project) === "Admin";
  const mine = seed.projects.filter((p) => acl.roleIn(p.id));
  const rows = db.secrets.filter(
    (s) =>
      mine.some((p) => p.id === s.project) && `${s.project}/${s.env}/${s.name}`.toLowerCase().includes(q.toLowerCase()),
  );
  // A workspace can hold thousands of secrets: show them a page at a time, back to the first on a new search.
  const { view, pager } = usePaging(rows, q, "secret");
  return (
    <section>
      <Head title="Secrets" />
      {mine.length === 0 ? (
        acl.isAdmin ? (
          <EmptyState
            title="No projects yet"
            action={
              <Button asChild>
                <a href="#/projects">
                  <Icon name="plus" />
                  New project
                </a>
              </Button>
            }
          >
            A project holds the secrets of one codebase. Create one to start adding secrets.
          </EmptyState>
        ) : (
          <EmptyState kind="no-access" title="You are not in any project yet">
            Ask {orgNoun() === "workspace" ? "a workspace" : "an organization"} admin to add you to one.
          </EmptyState>
        )
      ) : (
        <>
          <label className="relative mb-4 flex items-center [&_svg]:absolute [&_svg]:left-3 [&_svg]:text-muted-foreground [&_svg]:pointer-events-none [&_[data-slot=input]]:w-80 [&_[data-slot=input]]:pl-9 max-[860px]:[&_[data-slot=input]]:w-full">
            <span className="sr-only">Find a secret</span>
            <Icon name="search" />
            <Input type="search" placeholder="Find a secret" value={q} onChange={(e) => setQ(e.target.value)} />
          </label>
          {rows.length === 0 ? (
            q ? (
              <EmptyState kind="no-results" title={`No secret matches “${q}”`} />
            ) : (
              <EmptyState title="No secrets yet in these projects">Open a project and add one.</EmptyState>
            )
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  {/* The secret's name leads: it is what a person scans for; where it lives follows. */}
                  <TableHead>Name</TableHead>
                  <TableHead>Project</TableHead>
                  <TableHead>Environment</TableHead>
                  <TableHead>Version</TableHead>
                  <TableHead>Updated</TableHead>
                  <TableHead className="w-12">
                    <span className="sr-only">Actions</span>
                  </TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {view.rows.map((s) => (
                  <TableRow key={s.id}>
                    <TableCell className="font-mono font-medium">{s.name}</TableCell>
                    <TableCell>
                      <a className="ls-link" href={`#/secrets/${part(s.project)}/secrets/${part(s.env)}`}>
                        {s.project}
                      </a>
                    </TableCell>
                    <TableCell
                      className={
                        seed.projects.find((x) => x.id === s.project)?.prod.includes(s.env)
                          ? "text-(--warning-text)"
                          : undefined
                      }
                    >
                      {s.env}
                    </TableCell>
                    <TableCell>
                      {s.cloudRole ? <Badge variant="outline">Cloud role</Badge> : <Version n={s.version} />}
                    </TableCell>
                    <TableCell>
                      <When at={s.updated} />
                    </TableCell>
                    <TableCell className="text-right">
                      <RowActions
                        name={s.name}
                        actions={[
                          {
                            label: "Open",
                            run: () => (location.hash = `#/secrets/${part(s.project)}/secrets/${part(s.env)}`),
                          },
                          ...(canShare(s) && !s.cloudRole
                            ? [
                                {
                                  label: "Share by link",
                                  run: () => setSharing(s),
                                },
                              ]
                            : []),
                        ]}
                      />
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
          {pager}
        </>
      )}
      {sharing && <ShareSheet open onClose={() => setSharing(null)} secrets={[]} secret={sharing} />}
    </section>
  );
}
