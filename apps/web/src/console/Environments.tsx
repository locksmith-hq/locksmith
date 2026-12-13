// The workspace's environments page: the default environments every new project starts with (a project copies the
// list when it is made, and later changes leave existing projects alone). Each environment name has a page that shows
// which projects have one by that name.
import { part } from "./page-key";
import { Badge } from "@locksmith-hq/ui/badge";
import { Button } from "@locksmith-hq/ui/button";
import { ConfirmDialog } from "@locksmith-hq/ui/confirm-dialog";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@locksmith-hq/ui/dialog";
import { EmptyState } from "@locksmith-hq/ui/empty-state";
import { Field, FieldDescription, FieldError, FieldLabel } from "@locksmith-hq/ui/field";
import { Input } from "@locksmith-hq/ui/input";
import { RowActions } from "@locksmith-hq/ui/row-actions";
import { Stat } from "@locksmith-hq/ui/stat";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@locksmith-hq/ui/table";
import { useState, type FormEvent } from "react";
import { toast } from "sonner";
import * as seed from "./data";
import { write } from "./live";
import { Crumbs, Head, Icon, Switch, warn } from "./kit";
import { ago, plural } from "./time";
import { PictureTile } from "./WorkspaceIcon";

export function Environments({ env, secrets }: { env?: string; secrets: seed.Secret[] }) {
  return env ? (
    <EnvironmentPage env={decodeURIComponent(env)} secrets={secrets} />
  ) : (
    <EnvironmentList secrets={secrets} />
  );
}

/** An environment name as the API takes it: lowercase letters, digits and dashes. */
export const envName = (raw: string) =>
  raw
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9-]+/g, "-")
    .replace(/^-+|-+$/g, "");

const href = (env: string) => `#/environments/${encodeURIComponent(env)}`;

/** Projects that have an environment by this name, and the secrets in it across them. */
function usage(env: string, secrets: seed.Secret[]) {
  const projects = seed.projects.filter((p) => p.envs.includes(env));
  const inEnv = secrets.filter((s) => s.env === env && !s.decoy && projects.some((p) => p.id === s.project));
  return { projects, secrets: inEnv };
}

function EnvironmentList({ secrets }: { secrets: seed.Secret[] }) {
  const [envs, setEnvsNow] = useState(seed.defaults.envs);
  const [adding, setAdding] = useState(false);
  const [removing, setRemoving] = useState<string | null>(null);
  // The list is saved as a whole on every change; the page shows the change once the API took it.
  const save = (next: seed.DefaultEnv[], said: string) =>
    write(
      (r) => r.setDefaultEnvs(next),
      () => {
        seed.defaults.envs = next;
        setEnvsNow(next);
        toast.success(said, { description: "New projects start with this list." });
      },
      warn,
    );
  const move = (i: number, by: number) => {
    const next = [...envs];
    [next[i], next[i + by]] = [next[i + by]!, next[i]!];
    save(next, `Moved ${envs[i]!.name} ${by < 0 ? "up" : "down"}`);
  };
  return (
    <section>
      <Head
        title="Environments"
        sub="New projects start with these environments, in this order. Each project then keeps its own copy."
      >
        <Button onClick={() => setAdding(true)}>
          <Icon name="plus" />
          Add environment
        </Button>
      </Head>
      <div className="table-wrap">
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead className="w-12">Order</TableHead>
              <TableHead>Environment</TableHead>
              <TableHead>Projects</TableHead>
              <TableHead>Secrets</TableHead>
              <TableHead className="w-12">
                <span className="sr-only">Actions</span>
              </TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {envs.map((e, i) => {
              const u = usage(e.name, secrets);
              return (
                <TableRow key={e.name}>
                  <TableCell className="font-mono text-muted-foreground">{i + 1}</TableCell>
                  <TableCell>
                    <span className="flex items-center gap-2">
                      <a className="ls-link font-mono" href={href(e.name)}>
                        {e.name}
                      </a>
                      {e.production && <Badge className="tag-prod">Production</Badge>}
                    </span>
                  </TableCell>
                  <TableCell>{plural(u.projects.length, "project")}</TableCell>
                  <TableCell>{plural(u.secrets.length, "secret")}</TableCell>
                  <TableCell className="text-right">
                    <RowActions
                      name={e.name}
                      actions={[
                        { label: "Open", run: () => (location.hash = href(e.name)) },
                        {
                          label: e.production ? "Remove production tag" : "Tag as production",
                          run: () =>
                            save(
                              envs.map((x) => (x === e ? { ...x, production: !x.production } : x)),
                              e.production ? `${e.name} is no longer production` : `${e.name} is tagged production`,
                            ),
                        },
                        ...(i > 0 ? [{ label: "Move up", run: () => move(i, -1) }] : []),
                        ...(i < envs.length - 1 ? [{ label: "Move down", run: () => move(i, 1) }] : []),
                        ...(envs.length > 1 ? [{ label: "Remove", danger: true, run: () => setRemoving(e.name) }] : []),
                      ]}
                    />
                  </TableCell>
                </TableRow>
              );
            })}
          </TableBody>
        </Table>
      </div>
      <p className="mt-3 text-muted-foreground small">
        Changing this list does not change projects that already exist. To change one project's environments, open its
        settings.
      </p>
      <AddEnvironment
        open={adding}
        taken={envs.map((e) => e.name)}
        onClose={() => setAdding(false)}
        onAdd={(name, production) => {
          setAdding(false);
          save([...envs, { name, production }], `Added ${name}`);
        }}
      />
      {removing && (
        <ConfirmDialog
          open
          danger
          title={`Remove ${removing} from the defaults?`}
          confirmLabel={`Remove ${removing}`}
          onClose={() => setRemoving(null)}
          onConfirm={() =>
            save(
              envs.filter((e) => e.name !== removing),
              `Removed ${removing}`,
            )
          }
        >
          New projects will not get {removing}. Projects that already have it keep it, with its secrets.
        </ConfirmDialog>
      )}
    </section>
  );
}

function AddEnvironment({
  open,
  taken,
  onClose,
  onAdd,
}: {
  open: boolean;
  taken: string[];
  onClose: () => void;
  onAdd: (name: string, production: boolean) => void;
}) {
  const [raw, setRaw] = useState("");
  const [production, setProduction] = useState(false);
  const [tried, setTried] = useState(false);
  const name = envName(raw);
  const error = !name ? "Enter a name." : taken.includes(name) ? `${name} is already in the list.` : null;
  const close = () => {
    setRaw("");
    setProduction(false);
    setTried(false);
    onClose();
  };
  const submit = (e: FormEvent) => {
    e.preventDefault();
    setTried(true);
    if (error) return;
    onAdd(name, production);
    setRaw("");
    setProduction(false);
    setTried(false);
  };
  return (
    <Dialog open={open} onOpenChange={(o) => !o && close()}>
      <DialogContent className="sm:max-w-md">
        <form onSubmit={submit} className="grid gap-4">
          <DialogHeader>
            <DialogTitle>Add an environment</DialogTitle>
            <DialogDescription>New projects will start with it. Existing projects do not change.</DialogDescription>
          </DialogHeader>
          <Field data-invalid={(tried && !!error) || undefined}>
            <FieldLabel htmlFor="env-name">Name</FieldLabel>
            <Input
              id="env-name"
              value={raw}
              onChange={(e) => setRaw(e.target.value)}
              placeholder="preview"
              autoComplete="off"
              spellCheck={false}
              autoFocus
              aria-invalid={(tried && !!error) || undefined}
            />
            {tried && error ? (
              <FieldError>{error}</FieldError>
            ) : (
              <FieldDescription>
                {name && name !== raw.trim() ? (
                  <>
                    Saved as <span className="font-mono">{name}</span>.
                  </>
                ) : (
                  "Lowercase letters, digits and dashes."
                )}
              </FieldDescription>
            )}
          </Field>
          <label className="flex items-start justify-between gap-4">
            <span className="grid gap-1">
              <span className="font-medium">Production</span>
              <span className="text-muted-foreground small">
                Production secrets get extra guards, and only owners, admins and project admins can give access to them.
              </span>
            </span>
            <Switch label="Production" checked={production} onChange={setProduction} />
          </label>
          <DialogFooter>
            <Button type="button" variant="outline" onClick={close}>
              Cancel
            </Button>
            <Button type="submit">Add environment</Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}

/** One environment name: which projects have an environment by that name, and whether each tags it production. */
function EnvironmentPage({ env, secrets }: { env: string; secrets: seed.Secret[] }) {
  const u = usage(env, secrets);
  const isDefault = seed.defaults.envs.find((e) => e.name === env);
  if (!isDefault && u.projects.length === 0)
    return (
      <EmptyState
        kind="no-results"
        title={`There is no environment named ${env}`}
        action={
          <Button asChild variant="outline">
            <a href="#/environments">Back to environments</a>
          </Button>
        }
      />
    );
  const latest = (rows: seed.Secret[]) => (rows.length ? Math.max(...rows.map((s) => s.updated)) : null);
  return (
    <section>
      <Crumbs trail={[["Environments", "#/environments"], [env]]} />
      <Head
        title={env}
        sub={
          <span className="flex flex-wrap items-center gap-2">
            {isDefault?.production && <Badge className="tag-prod">Production</Badge>}
            {isDefault
              ? "A default environment: new projects start with it."
              : "Not a default environment: only projects that added it have it."}
          </span>
        }
      />
      <div className="mb-4 grid grid-cols-3 gap-4 max-[860px]:grid-cols-1">
        <Stat label="Projects" value={u.projects.length} note="Have an environment by this name" />
        <Stat label="Secrets" value={u.secrets.length} note="Across those projects" />
        <Stat
          label="Last change"
          value={(() => {
            const t = latest(u.secrets);
            return t ? ago(t) : "Never";
          })()}
          note="Newest secret change here"
        />
      </div>
      {u.projects.length === 0 ? (
        <EmptyState size="compact" title="No project has this environment yet">
          Projects made from now on start with it.
        </EmptyState>
      ) : (
        <div className="table-wrap">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Project</TableHead>
                <TableHead>Secrets</TableHead>
                <TableHead>Last change</TableHead>
                <TableHead className="w-12">
                  <span className="sr-only">Actions</span>
                </TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {u.projects.map((p) => {
                const rows = u.secrets.filter((s) => s.project === p.id);
                const open = `#/secrets/${part(p.id)}/secrets/${part(env)}`;
                const changed = latest(rows);
                return (
                  <TableRow key={p.id}>
                    <TableCell>
                      <span className="flex items-center gap-2.5 [&_.av]:size-7 [&_.av]:text-[11px]">
                        <PictureTile scope name={p.id} src={p.avatar} />
                        <a className="ls-link" href={open}>
                          {p.id}
                        </a>
                      </span>
                    </TableCell>
                    <TableCell>{plural(rows.length, "secret")}</TableCell>
                    <TableCell className="text-muted-foreground">{changed ? ago(changed) : "Never"}</TableCell>
                    <TableCell className="text-right">
                      <RowActions
                        name={p.id}
                        actions={[
                          { label: "Open secrets", run: () => (location.hash = open) },
                          {
                            label: "Project settings",
                            run: () => (location.hash = `#/projects/${part(p.id)}/settings`),
                          },
                        ]}
                      />
                    </TableCell>
                  </TableRow>
                );
              })}
            </TableBody>
          </Table>
        </div>
      )}
    </section>
  );
}
