// The workspace's environments page: the default environments every new project starts with (a project copies the
// list when it is made, and later changes leave existing projects alone). Each environment name has a page that shows
// which projects have one by that name.
import { DocsLink } from "./docs";
import { part } from "./page-key";
import { Badge } from "@locksmith-hq/ui/badge";
import { Button } from "@locksmith-hq/ui/button";
import { Card } from "@locksmith-hq/ui/card";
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
import { PageTabs } from "@locksmith-hq/ui/page-tabs";
import { RowActions } from "@locksmith-hq/ui/row-actions";
import { SettingRow } from "@locksmith-hq/ui/setting-row";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@locksmith-hq/ui/table";
import { useEffect, useState, type FormEvent, type ReactNode } from "react";
import { toast } from "sonner";
import * as seed from "./data";
import { write } from "./live";
import { Crumbs, Head, Icon, Switch, warn } from "./kit";
import { ago, plural, timeTitle } from "./time";
import { PictureTile } from "./WorkspaceIcon";

type SetSecrets = (f: (ss: seed.Secret[]) => seed.Secret[]) => void;

export function Environments({
  env,
  tab,
  secrets,
  setSecrets = () => {},
}: {
  env?: string;
  /** "settings" opens the environment's Settings tab; anything else its Projects tab. */
  tab?: string;
  secrets: seed.Secret[];
  setSecrets?: SetSecrets;
}) {
  return env ? (
    <EnvironmentPage
      env={decodeURIComponent(env)}
      settings={tab === "settings"}
      secrets={secrets}
      setSecrets={setSecrets}
    />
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
      <Head title="Environments">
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
                      <a className="ls-link min-w-0 wrap-anywhere font-mono" href={href(e.name)}>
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
                          label: e.production ? "Remove production tag" : "Tag as production",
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
      <p className="mt-3 text-pretty text-muted-foreground small">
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
            <FieldLabel required htmlFor="env-name">
              Name
            </FieldLabel>
            <Input
              aria-required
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

/** One environment name across the workspace: a Projects tab (the default) and a Settings tab that saves its changes. */
function EnvironmentPage({
  env,
  settings,
  secrets,
  setSecrets,
}: {
  env: string;
  settings: boolean;
  secrets: seed.Secret[];
  setSecrets: SetSecrets;
}) {
  const u = usage(env, secrets);
  const isDefault = seed.defaults.envs.find((e) => e.name === env);
  // Production belongs to the environment: the default's mark, or, for one that is not a default, every project's.
  const production = isDefault
    ? isDefault.production
    : u.projects.length > 0 && u.projects.every((p) => p.prod.includes(env));
  const [linking, setLinking] = useState(false);
  const [deleting, setDeleting] = useState(false);
  const [, redraw] = useState(0);
  const unlinked = seed.projects.filter((p) => !p.envs.includes(env));
  // Adds the environment to each chosen project; production follows the environment's mark.
  const link = (ids: string[]) =>
    write(
      async (r) => {
        for (const p of ids) {
          await r.createEnv(p, env);
          if (production) await r.setProduction(p, env, true);
        }
      },
      () => {
        for (const p of seed.projects.filter((x) => ids.includes(x.id))) {
          p.envs = [...p.envs, env];
          if (production) p.prod = [...p.prod, env];
        }
        setLinking(false);
        redraw((n) => n + 1);
        toast.success(`Linked ${env} to ${plural(ids.length, "project")}`);
      },
      warn,
    );
  // One save for the whole Settings tab: the name (in every project that has it and in the defaults, so the page
  // keeps meaning one thing), the production mark and whether new projects start with it.
  // Resolves once the save is done or refused, so the form stays busy (and Save off) until then.
  const save = (next: EnvSettings) =>
    new Promise<void>((settled) =>
      write(
        async (r) => {
          const name = next.name;
          if (name !== env) for (const p of u.projects) await r.renameEnv(p.id, env, name);
          if (next.production !== production)
            for (const p of u.projects) await r.setProduction(p.id, name, next.production);
          const defaults = nextDefaults(env, next);
          if (defaults) await r.setDefaultEnvs(defaults);
        },
        () => {
          const name = next.name;
          const defaults = nextDefaults(env, next);
          for (const p of u.projects) {
            p.envs = p.envs.map((e) => (e === env ? name : e));
            seed.moveLimits(p, env, name);
            // Only a changed mark is written, so a project keeps its own mark otherwise.
            const mark = next.production !== production ? next.production : p.prod.includes(env);
            const rest = p.prod.filter((e) => e !== env);
            p.prod = mark ? [...rest, name] : rest;
          }
          if (defaults) seed.defaults.envs = defaults;
          if (name !== env)
            setSecrets((ss) =>
              ss.map((s) => (s.env === env && u.projects.some((p) => p.id === s.project) ? { ...s, env: name } : s)),
            );
          redraw((n) => n + 1);
          toast.success(`Saved ${name}`);
          settled();
          if (name !== env) location.hash = `${href(name)}/settings`;
        },
        (message) => {
          warn(message);
          settled();
        },
      ),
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
          seed.moveLimits(p, env);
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
  return (
    <section>
      <Crumbs trail={[["Environments", "#/environments"], [env]]} />
      {/* No action in the header: it stays the same height on both tabs, so the tabs do not move between them. */}
      <Head title={env} />
      <PageTabs
        className="mb-5"
        label={env}
        current={settings ? "settings" : "projects"}
        items={[
          {
            id: "projects",
            href: href(env),
            label: (
              <>
                Projects <span className="n">{u.projects.length}</span>
              </>
            ),
          },
          { id: "settings", href: `${href(env)}/settings`, label: "Settings" },
        ]}
      />
      <LinkProjects
        open={linking}
        env={env}
        projects={unlinked.map((p) => p.id)}
        onClose={() => setLinking(false)}
        onLink={link}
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
      {settings ? (
        <EnvironmentSettings
          key={env}
          env={env}
          saved={{ name: env, production, included: !!isDefault }}
          onlyDefault={!!isDefault && seed.defaults.envs.length === 1}
          taken={[...taken].filter((n) => n !== env)}
          projects={u.projects.length}
          secrets={u.secrets.length}
          onSave={save}
          onDelete={() => setDeleting(true)}
        />
      ) : (
        <EnvironmentProjects
          env={env}
          u={u}
          action={
            <Button
              onClick={() => setLinking(true)}
              disabled={unlinked.length === 0}
              title={unlinked.length === 0 ? "Every project already has this environment." : undefined}
            >
              <Icon name="plus" />
              Link projects
            </Button>
          }
        />
      )}
    </section>
  );
}

type EnvSettings = { name: string; production: boolean; included: boolean };

/** The default environments after a save, or null when they do not change. */
function nextDefaults(env: string, next: EnvSettings): seed.DefaultEnv[] | null {
  const was = seed.defaults.envs.find((e) => e.name === env);
  if (!next.included) return was ? seed.defaults.envs.filter((e) => e !== was) : null;
  const row = { name: next.name, production: next.production };
  if (!was) return [...seed.defaults.envs, row];
  if (was.name === row.name && was.production === row.production) return null;
  return seed.defaults.envs.map((e) => (e === was ? row : e));
}

const latest = (rows: seed.Secret[]) => (rows.length ? Math.max(...rows.map((s) => s.updated)) : null);

function EnvironmentProjects({ env, u, action }: { env: string; u: ReturnType<typeof usage>; action: ReactNode }) {
  return (
    <>
      {/* The tab's toolbar: the totals in one line at the left (the tab already counts the projects, and each row its
          own secrets), the tab's action at the right. */}
      <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
        <p className="m-0 text-[13px] text-muted-foreground">
          {u.projects.length > 0 && (
            <>
              {plural(u.secrets.length, "secret")} across {plural(u.projects.length, "project")}.{" "}
              {(() => {
                const t = latest(u.secrets);
                return t ? <span title={timeTitle(t)}>Last changed {ago(t)}.</span> : "Nothing changed here yet.";
              })()}
            </>
          )}
        </p>
        {action}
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
                            label: "Open project",
                            run: () => (location.hash = `#/projects/${part(p.id)}`),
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
    </>
  );
}

/** The Settings tab: a form that saves name, production mark and default together, then the delete zone. */
function EnvironmentSettings({
  env,
  saved,
  onlyDefault,
  taken,
  projects,
  secrets,
  onSave,
  onDelete,
}: {
  env: string;
  saved: EnvSettings;
  onlyDefault: boolean;
  taken: string[];
  projects: number;
  secrets: number;
  onSave: (next: EnvSettings) => Promise<unknown> | void;
  onDelete: () => void;
}) {
  const [raw, setRaw] = useState(saved.name);
  const [production, setProduction] = useState(saved.production);
  const [included, setIncluded] = useState(saved.included);
  const [busy, setBusy] = useState(false);
  useEffect(() => {
    setRaw(saved.name);
    setProduction(saved.production);
    setIncluded(saved.included);
  }, [saved.name, saved.production, saved.included]);
  const name = envName(raw);
  const error = !name
    ? "Enter a name."
    : name.length > MAX_NAME
      ? `Use at most ${MAX_NAME} characters.`
      : taken.includes(name)
        ? `${name} already exists.`
        : null;
  const changed = name !== saved.name || production !== saved.production || included !== saved.included;
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (error || !changed) return;
    setBusy(true);
    try {
      await onSave({ name, production, included });
    } finally {
      setBusy(false);
    }
  };
  const reset = () => {
    setRaw(saved.name);
    setProduction(saved.production);
    setIncluded(saved.included);
  };
  return (
    <>
      <Card variant="panel" className="panel form mb-4" role="region" aria-labelledby="env-general">
        <form onSubmit={submit}>
          <h2 id="env-general">General</h2>
          <p className="text-muted-foreground">
            {projects
              ? `Changes apply in ${plural(projects, "project")} that have ${env}. Secrets, access and syncs stay as they are.`
              : "Changes apply to projects made from now on."}
          </p>
          <Field className="mt-4 max-w-md" data-invalid={!!error || undefined}>
            <FieldLabel required htmlFor="env-name">
              Name
            </FieldLabel>
            <Input
              aria-required
              id="env-name"
              value={raw}
              onChange={(e) => setRaw(e.target.value)}
              autoComplete="off"
              spellCheck={false}
              aria-invalid={!!error || undefined}
            />
            {error ? (
              <FieldError>{error}</FieldError>
            ) : (
              <FieldDescription>
                {name !== raw.trim() ? (
                  <>
                    Saved as <span className="font-mono">{name}</span>.
                  </>
                ) : (
                  "Lowercase letters, digits and dashes."
                )}
              </FieldDescription>
            )}
          </Field>
          <div className="mt-4">
            <SettingRow
              title="Production"
              about="Marks this environment as production in every project that has it, so production rules and alerts apply."
            >
              <Switch label="Production" checked={production} onChange={setProduction} />
            </SettingRow>
            <SettingRow
              title="Include in new projects"
              about={
                onlyDefault && included
                  ? "This is the only default environment, so new projects keep it until another one is added."
                  : "New projects start with this environment. Existing projects are not changed."
              }
            >
              <Switch
                label="Include in new projects"
                checked={included}
                disabled={onlyDefault && saved.included}
                onChange={setIncluded}
              />
            </SettingRow>
          </div>
          <div className="mt-4 flex justify-end gap-2">
            <Button type="button" variant="outline" disabled={!changed || busy} onClick={reset}>
              Discard
            </Button>
            <Button type="submit" disabled={!changed || !!error || busy}>
              Save changes
            </Button>
          </div>
        </form>
      </Card>
      <Card variant="panel" className="panel block" role="region" aria-label="Delete environment">
        <SettingRow
          title="Delete environment"
          about={
            projects
              ? `Removes ${env} from ${plural(projects, "project")} with ${plural(secrets, "secret")}. Agents lose access to them.`
              : `Removes ${env} from the default environments.`
          }
        >
          <Button variant="destructive" onClick={onDelete}>
            Delete environment
          </Button>
        </SettingRow>
      </Card>
    </>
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
        <DialogHeader icon={<Icon name="s_layers" />}>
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
