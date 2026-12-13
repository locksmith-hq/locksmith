// The workspace's environments page: the default environments every new project starts with (a project copies the
// list when it is made, and later changes leave existing projects alone). Each environment name has a page that shows
// which projects have one by that name.
import { DocsLink } from "./docs";
import { part } from "./page-key";
import { Badge } from "@locksmith-hq/ui/badge";
import { Button } from "@locksmith-hq/ui/button";
import { Checkbox } from "@locksmith-hq/ui/checkbox";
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

type SetSecrets = (f: (ss: seed.Secret[]) => seed.Secret[]) => void;

export function Environments({
  env,
  secrets,
  setSecrets = () => {},
}: {
  env?: string;
  secrets: seed.Secret[];
  setSecrets?: SetSecrets;
}) {
  return env ? (
    <EnvironmentPage env={decodeURIComponent(env)} secrets={secrets} setSecrets={setSecrets} />
  ) : (
    <EnvironmentList secrets={secrets} />
  );
}

/** An environment name the way the console writes it: lowercase letters, digits and dashes. */
export const envName = (raw: string) =>
  raw
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9-]+/g, "-")
    .replace(/^-+|-+$/g, "");

/** The API's longest name (`MAX_NAME_CHARS`). */
const MAX_NAME = 200;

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
  // Resolves once the API took the change; rejects with its message, which the caller shows (or `warn` when none does).
  const save = (next: seed.DefaultEnv[], said: string, fail: (m: string) => void = warn) =>
    new Promise<void>((done, refused) =>
      write(
        (r) => r.setDefaultEnvs(next),
        () => {
          seed.defaults.envs = next;
          setEnvsNow(next);
          toast.success(said, { description: "New projects start with this list." });
          done();
        },
        (m) => {
          fail(m);
          refused(new Error(m));
        },
      ),
    ).catch(() => {});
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
                        { label: "View details", run: () => (location.hash = href(e.name)) },
                        {
                          label: e.production ? "Unmark as production" : "Mark as production",
                          run: () =>
                            save(
                              envs.map((x) => (x === e ? { ...x, production: !x.production } : x)),
                              e.production ? `${e.name} is no longer production` : `${e.name} is tagged production`,
                            ),
                        },
                        ...(i > 0 ? [{ label: "Move up", run: () => move(i, -1) }] : []),
                        ...(i < envs.length - 1 ? [{ label: "Move down", run: () => move(i, 1) }] : []),
                        ...(envs.length > 1
                          ? [{ label: "Remove from defaults", danger: true, run: () => setRemoving(e.name) }]
                          : []),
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
        onAdd={(name, production, fail) =>
          save([...envs, { name, production }], `Added ${name}`, fail).then(() => {
            if (seed.defaults.envs.some((e) => e.name === name)) setAdding(false);
          })
        }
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
  /** Saves; calls `fail` with the API's refusal, which the dialog shows and stays open for. */
  onAdd: (name: string, production: boolean, fail: (m: string) => void) => Promise<void>;
}) {
  const [raw, setRaw] = useState("");
  const [production, setProduction] = useState(false);
  const [tried, setTried] = useState(false);
  const [refused, setRefused] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const name = envName(raw);
  const error = !name
    ? "Enter a name."
    : name.length > MAX_NAME
      ? `Use at most ${MAX_NAME} characters.`
      : taken.includes(name)
        ? `${name} is already in the list.`
        : refused;
  const close = () => {
    setRaw("");
    setProduction(false);
    setTried(false);
    setRefused(null);
    onClose();
  };
  const submit = (e: FormEvent) => {
    e.preventDefault();
    setTried(true);
    if (error || busy) return;
    setBusy(true);
    void onAdd(name, production, setRefused).then(() => {
      setBusy(false);
      if (!seed.defaults.envs.some((x) => x.name === name)) return;
      setRaw("");
      setProduction(false);
      setTried(false);
    });
  };
  return (
    <Dialog open={open} onOpenChange={(o) => !o && close()}>
      <DialogContent className="sm:max-w-md">
        <form onSubmit={submit} className="grid gap-4">
          <DialogHeader>
            <DialogTitle>Add an environment</DialogTitle>
            <DialogDescription>New projects will start with it. Existing projects do not change.</DialogDescription>
            <DocsLink topic="environments" />
          </DialogHeader>
          <Field data-invalid={(tried && !!error) || undefined}>
            <FieldLabel htmlFor="env-name">Name</FieldLabel>
            <Input
              id="env-name"
              value={raw}
              onChange={(e) => {
                setRaw(e.target.value);
                setRefused(null);
              }}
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
            <Button type="submit" disabled={busy}>
              Add environment
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}

/** One environment name across the workspace: the projects that have it, its secrets, and its actions. */
function EnvironmentPage({
  env,
  secrets,
  setSecrets,
}: {
  env: string;
  secrets: seed.Secret[];
  setSecrets: SetSecrets;
}) {
  const u = usage(env, secrets);
  const isDefault = seed.defaults.envs.find((e) => e.name === env);
  const [renaming, setRenaming] = useState(false);
  const [linking, setLinking] = useState(false);
  const unlinked = seed.projects.filter((p) => !p.envs.includes(env));
  // Adds the environment to each chosen project; production follows the default's mark.
  const link = (ids: string[]) =>
    write(
      async (r) => {
        for (const p of ids) {
          await r.createEnv(p, env);
          if (isDefault?.production) await r.setProduction(p, env, true);
        }
      },
      () => {
        for (const p of seed.projects.filter((x) => ids.includes(x.id))) {
          p.envs = [...p.envs, env];
          if (isDefault?.production) p.prod = [...p.prod, env];
        }
        setLinking(false);
        redraw((n) => n + 1);
        toast.success(`Linked ${env} to ${plural(ids.length, "project")}`);
      },
      warn,
    );
  const [deleting, setDeleting] = useState(false);
  const [, redraw] = useState(0);
  const defaults = (next: seed.DefaultEnv[], said: string) =>
    write(
      (r) => r.setDefaultEnvs(next),
      () => {
        seed.defaults.envs = next;
        redraw((n) => n + 1);
        toast.success(said);
      },
      warn,
    );
  // Renaming changes the name in every project that has it and in the defaults, so the page keeps meaning one thing.
  const rename = (name: string) =>
    write(
      async (r) => {
        for (const p of u.projects) await r.renameEnv(p.id, env, name);
        if (isDefault) await r.setDefaultEnvs(seed.defaults.envs.map((e) => (e.name === env ? { ...e, name } : e)));
      },
      () => {
        for (const p of u.projects) {
          p.envs = p.envs.map((e) => (e === env ? name : e));
          p.prod = p.prod.map((e) => (e === env ? name : e));
        }
        seed.defaults.envs = seed.defaults.envs.map((e) => (e.name === env ? { ...e, name } : e));
        setSecrets((ss) =>
          ss.map((s) => (s.env === env && u.projects.some((p) => p.id === s.project) ? { ...s, env: name } : s)),
        );
        setRenaming(false);
        toast.success(`Renamed ${env} to ${name}`);
        location.hash = href(name);
      },
      warn,
    );
  const remove = () =>
    write(
      async (r) => {
        for (const p of u.projects) await r.deleteEnv(p.id, env);
        if (isDefault) await r.setDefaultEnvs(seed.defaults.envs.filter((e) => e.name !== env));
      },
      () => {
        for (const p of u.projects) {
          p.envs = p.envs.filter((e) => e !== env);
          p.prod = p.prod.filter((e) => e !== env);
        }
        seed.defaults.envs = seed.defaults.envs.filter((e) => e.name !== env);
        setSecrets((ss) => ss.filter((s) => !(s.env === env && u.projects.some((p) => p.id === s.project))));
        toast.success(`Deleted ${env}`);
        location.hash = "#/environments";
      },
      warn,
    );
  const taken = new Set([...seed.defaults.envs.map((e) => e.name), ...u.projects.flatMap((p) => p.envs)]);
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
      >
        <Button
          onClick={() => setLinking(true)}
          disabled={unlinked.length === 0}
          title={unlinked.length === 0 ? "Every project already has this environment." : undefined}
        >
          <Icon name="plus" />
          Link projects
        </Button>
        <RowActions
          name={env}
          actions={[
            { label: "Rename environment", run: () => setRenaming(true) },
            ...(isDefault
              ? [
                  {
                    label: isDefault.production ? "Unmark as production" : "Mark as production",
                    run: () =>
                      defaults(
                        seed.defaults.envs.map((e) => (e === isDefault ? { ...e, production: !e.production } : e)),
                        isDefault.production
                          ? `${env} is no longer marked as production`
                          : `${env} is marked as production`,
                      ),
                  },
                  ...(seed.defaults.envs.length > 1
                    ? [
                        {
                          label: "Exclude from new projects",
                          run: () =>
                            defaults(
                              seed.defaults.envs.filter((e) => e !== isDefault),
                              `New projects will not get ${env}`,
                            ),
                        },
                      ]
                    : []),
                ]
              : [
                  {
                    label: "Include in new projects",
                    run: () =>
                      defaults(
                        [...seed.defaults.envs, { name: env, production: false }],
                        `New projects will get ${env}`,
                      ),
                  },
                ]),
            { label: "Delete environment", danger: true, run: () => setDeleting(true) },
          ]}
        />
      </Head>
      <LinkProjects
        open={linking}
        env={env}
        projects={unlinked.map((p) => p.id)}
        onClose={() => setLinking(false)}
        onLink={link}
      />
      <RenameEnvironment
        open={renaming}
        env={env}
        taken={[...taken].filter((n) => n !== env)}
        projects={u.projects.length}
        onClose={() => setRenaming(false)}
        onRename={rename}
      />
      {deleting && (
        <ConfirmDialog
          open
          danger
          title={`Delete ${env}?`}
          confirmLabel={`Delete ${env}`}
          confirmText={env}
          onClose={() => setDeleting(false)}
          onConfirm={remove}
        >
          {u.projects.length
            ? `It goes from ${plural(u.projects.length, "project")} with its ${plural(u.secrets.length, "secret")}, and agents lose access to them.`
            : "No project has it."}
          {isDefault ? " New projects will not get it." : ""} Deleted data is kept for the retention period, then
          purged.
        </ConfirmDialog>
      )}
      <div className="mb-4 grid grid-cols-3 gap-4 max-[860px]:grid-cols-1">
        <Stat label="Projects" value={u.projects.length} note="Associated with this environment" />
        <Stat label="Secrets" value={u.secrets.length} note="In this environment, across projects" />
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
                          { label: "View secrets", run: () => (location.hash = open) },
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

function RenameEnvironment({
  open,
  env,
  taken,
  projects,
  onClose,
  onRename,
}: {
  open: boolean;
  env: string;
  taken: string[];
  projects: number;
  onClose: () => void;
  onRename: (name: string) => void;
}) {
  const [raw, setRaw] = useState(env);
  const [tried, setTried] = useState(false);
  const name = envName(raw);
  const error = !name
    ? "Enter a name."
    : name === env
      ? "That is its name already."
      : taken.includes(name)
        ? `${name} already exists.`
        : null;
  const close = () => {
    setRaw(env);
    setTried(false);
    onClose();
  };
  const submit = (e: FormEvent) => {
    e.preventDefault();
    setTried(true);
    if (!error) onRename(name);
  };
  return (
    <Dialog open={open} onOpenChange={(o) => !o && close()}>
      <DialogContent className="sm:max-w-md">
        <form onSubmit={submit} className="grid gap-4">
          <DialogHeader>
            <DialogTitle>Rename {env}</DialogTitle>
            <DialogDescription>
              {projects
                ? `The new name applies in ${plural(projects, "project")} and for new projects. Secrets, access and syncs stay as they are.`
                : "The new name applies for new projects."}
            </DialogDescription>
          </DialogHeader>
          <Field data-invalid={(tried && !!error) || undefined}>
            <FieldLabel htmlFor="env-rename">New name</FieldLabel>
            <Input
              id="env-rename"
              value={raw}
              onChange={(e) => setRaw(e.target.value)}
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
          <DialogFooter>
            <Button type="button" variant="outline" onClick={close}>
              Cancel
            </Button>
            <Button type="submit">Rename</Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}

function LinkProjects({
  open,
  env,
  projects,
  onClose,
  onLink,
}: {
  open: boolean;
  env: string;
  projects: string[];
  onClose: () => void;
  onLink: (ids: string[]) => void;
}) {
  const [picked, setPicked] = useState<string[]>([]);
  const close = () => {
    setPicked([]);
    onClose();
  };
  return (
    <Dialog open={open} onOpenChange={(o) => !o && close()}>
      <DialogContent className="sm:max-w-md">
        <DialogHeader>
          <DialogTitle>Link projects to {env}</DialogTitle>
          <DialogDescription>Each project you pick gets an empty {env} environment of its own.</DialogDescription>
        </DialogHeader>
        <ul className="grid gap-1 p-0 list-none max-h-72 overflow-y-auto">
          {projects.map((id) => {
            const p = seed.projects.find((x) => x.id === id);
            return (
              <li key={id}>
                <label className="flex items-center gap-3 rounded-md px-2 py-1.5 hover:bg-muted [&_.av]:size-7 [&_.av]:text-[11px]">
                  <Checkbox
                    checked={picked.includes(id)}
                    onCheckedChange={(on) => setPicked((xs) => (on ? [...xs, id] : xs.filter((x) => x !== id)))}
                  />
                  <PictureTile scope name={id} src={p?.avatar} />
                  {id}
                </label>
              </li>
            );
          })}
        </ul>
        <DialogFooter>
          <Button type="button" variant="outline" onClick={close}>
            Cancel
          </Button>
          <Button
            type="button"
            disabled={picked.length === 0}
            onClick={() => {
              onLink(picked);
              setPicked([]);
            }}
          >
            {picked.length ? `Link ${plural(picked.length, "project")}` : "Link projects"}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
