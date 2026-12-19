// Add connection: a dialog that lists every system Locksmith syncs secrets to, by category, with each company's
// mark; picking one opens that company's own dialog. A built provider's dialog asks for exactly the fields its
// manifest declares (from the API's provider list). A planned one says it is not available yet. Secret sign-in fields
// name a secret the project already keeps, so no key is ever typed here.
import { DocsLink } from "./docs";
import { Alert, AlertDescription } from "@locksmith-hq/ui/alert";
import { Badge } from "@locksmith-hq/ui/badge";
import { BrandIcon } from "@locksmith-hq/ui/brand-icon";
import { Button } from "@locksmith-hq/ui/button";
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
import { InputGroup, InputGroupAddon, InputGroupInput } from "@locksmith-hq/ui/input-group";
import type { IntegrationProvider, NewConnection } from "@locksmith/control-plane-client";
import { SYNC_CATALOG, SYNC_CATEGORIES, providerIcon, type SyncTarget } from "@locksmith/integrations";
import { useState, type FormEvent } from "react";
import { Dropdown, Option } from "../Dropdown";
import { Icon, secrets } from "./kit";
import { Modal, ModalBody, ModalDescription, ModalHeader, ModalTitle } from "./Modal";

type ProviderField = IntegrationProvider["config"][number];

/** What the dialog sends: the project the connection belongs to and the API's body for it. */
export type ConnectionDraft = {
  project: string;
  body: Omit<NewConnection, "project_id">;
  provider: IntegrationProvider;
};

/** A company's mark, or its initials on a tile when Simple Icons has no mark for it. Decorative: the name is beside it. */
function CompanyMark({ id, name, size = 20 }: { id: string; name: string; size?: number }) {
  const icon = providerIcon(id);
  if (icon) return <BrandIcon svg={icon.svg} mono={icon.mono} size={size} className="flex-none" />;
  const letters = name
    .split(/[\s.-]+/)
    .filter((w) => /^[A-Za-z0-9]/.test(w))
    .slice(0, 2)
    .map((w) => w[0]!.toUpperCase())
    .join("");
  return (
    <span
      aria-hidden="true"
      className="grid flex-none place-items-center rounded-[5px] bg-muted font-semibold text-muted-foreground"
      style={{ width: size, height: size, fontSize: Math.round(size * 0.45) }}
    >
      {letters}
    </span>
  );
}

/** The catalog, each entry with the API's provider when the build can run its syncs. */
const entriesOf = (providers: IntegrationProvider[]) => {
  const built = new Map(providers.filter((p) => p.available && p.capabilities.sync_out).map((p) => [p.id, p]));
  const listed = new Set(SYNC_CATALOG.map((t) => t.id));
  // A provider the API has and the catalog does not yet list still shows, under its own category.
  const extra: SyncTarget[] = [...built.values()]
    .filter((p) => !listed.has(p.id))
    .map((p) => ({ id: p.id, name: p.name, category: "Data and infrastructure", what: "" }));
  return [...SYNC_CATALOG, ...extra].map((t) => ({ ...t, provider: built.get(t.id) }));
};

type Entry = ReturnType<typeof entriesOf>[number];

export function AddConnection({
  providers,
  projects,
  project,
  onClose,
  onConnect,
}: {
  providers: IntegrationProvider[];
  /** The projects whose connections the viewer manages. */
  projects: string[];
  /** The project to preselect, when the page is scoped to one. */
  project?: string;
  onClose: () => void;
  /** Makes the connection; rejects with a message to show in the dialog. */
  onConnect: (draft: ConnectionDraft) => Promise<void>;
}) {
  const [q, setQ] = useState("");
  const [picked, setPicked] = useState<Entry | null>(null);
  const entries = entriesOf(providers);
  const needle = q.trim().toLowerCase();
  const shown = entries.filter(
    (e) => !needle || e.name.toLowerCase().includes(needle) || e.category.toLowerCase().includes(needle),
  );
  return (
    <>
      {!picked && (
        <Modal onClose={onClose}>
          <ModalHeader>
            <ModalTitle>Add a connection</ModalTitle>
            <ModalDescription>Pick the system to sync secrets to.</ModalDescription>
            <DocsLink topic="integrations" />
          </ModalHeader>
          <ModalBody className="grid content-start gap-5">
            <InputGroup>
              <InputGroupAddon>
                <Icon name="search" />
              </InputGroupAddon>
              <InputGroupInput
                autoFocus
                value={q}
                onChange={(e) => setQ(e.target.value)}
                placeholder="Search systems"
                aria-label="Search systems"
              />
            </InputGroup>
            {shown.length === 0 && (
              <EmptyState kind="no-results" size="compact" title="No system matches">
                Try another name.
              </EmptyState>
            )}
            {SYNC_CATEGORIES.map((c) => {
              const list = shown.filter((e) => e.category === c);
              if (list.length === 0) return null;
              return (
                <section key={c} aria-label={c} className="grid gap-1">
                  <h3 className="m-0 px-2 text-[12px] font-semibold tracking-wide text-muted-foreground uppercase">
                    {c}
                  </h3>
                  <ul className="m-0 grid list-none gap-0.5 p-0">
                    {list.map((e) => (
                      <li key={e.id}>
                        <Button
                          type="button"
                          variant="ghost"
                          className="flex h-auto w-full items-center justify-start gap-3 px-2 py-2 text-left font-normal"
                          onClick={() => setPicked(e)}
                        >
                          <CompanyMark id={e.id} name={e.name} />
                          <span className="grid min-w-0 flex-1 gap-0.5">
                            <span className="truncate font-medium text-foreground">{e.name}</span>
                            {e.what && <span className="truncate text-[12px] text-muted-foreground">{e.what}</span>}
                          </span>
                          {!e.provider && <Badge variant="outline">Soon</Badge>}
                        </Button>
                      </li>
                    ))}
                  </ul>
                </section>
              );
            })}
          </ModalBody>
        </Modal>
      )}
      {picked && (
        <ConnectDialog
          entry={picked}
          projects={projects}
          project={project}
          onBack={() => setPicked(null)}
          onConnect={async (d) => {
            await onConnect(d);
            onClose();
          }}
        />
      )}
    </>
  );
}

/** One field of a provider's form: a plain input, or a choice. */
function PlainField({ f, prefix, id }: { f: ProviderField; prefix: string; id: string }) {
  const name = `${prefix}.${f.name}`;
  return (
    <Field>
      <FieldLabel htmlFor={`${id}-${name}`}>
        {f.label}
        {!f.required && <span className="text-muted-foreground"> (optional)</span>}
      </FieldLabel>
      {f.choices ? (
        <Dropdown name={name} defaultValue={f.default ?? f.choices[0]} aria-label={f.label}>
          {f.choices.map((c) => (
            <Option key={c}>{c}</Option>
          ))}
        </Dropdown>
      ) : (
        <Input
          id={`${id}-${name}`}
          name={name}
          required={f.required && !f.default}
          defaultValue={f.default ?? ""}
          placeholder={f.example ?? ""}
          pattern={f.pattern ?? undefined}
          autoComplete="off"
          spellCheck={false}
        />
      )}
      {f.help && <FieldDescription>{f.help}</FieldDescription>}
    </Field>
  );
}

const valuesOf = (form: FormData, fields: ProviderField[], prefix: string) =>
  Object.fromEntries(
    fields
      .map((f) => [f.name, String(form.get(`${prefix}.${f.name}`) ?? "").trim()] as const)
      .filter(([, v]) => v !== ""),
  );

/** The dialog for one company: its mark and name, and the fields its manifest asks for. */
function ConnectDialog({
  entry,
  projects,
  project: start,
  onBack,
  onConnect,
}: {
  entry: Entry;
  projects: string[];
  project?: string;
  onBack: () => void;
  onConnect: (d: ConnectionDraft) => Promise<void>;
}) {
  const p = entry.provider;
  const [project, setProject] = useState(start && projects.includes(start) ? start : (projects[0] ?? ""));
  const [method, setMethod] = useState(p?.auth[0]?.method ?? "");
  const auth = p?.auth.find((a) => a.method === method) ?? p?.auth[0];
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const own = secrets.filter((s) => s.project === project);
  const id = `conn-${entry.id}`;
  // The target fields the provider checks the sign-in on (a repository, a workspace): asked here so the connection
  // is tested before it is saved.
  const target = p?.scope.filter((f) => p.check_scope.includes(f.name)) ?? [];
  const submit = (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    if (!p || !auth) return;
    const form = new FormData(e.currentTarget);
    const credentials: Record<string, { secret_id?: string; text?: string }> = {};
    for (const f of auth.fields) {
      const v = String(form.get(`auth.${f.name}`) ?? "").trim();
      if (v) credentials[f.name] = f.sealed ? { secret_id: v } : { text: v };
    }
    setBusy(true);
    setError("");
    onConnect({
      project,
      provider: p,
      body: {
        name: String(form.get("name") ?? "").trim(),
        provider: p.id,
        auth_method: auth.method,
        config: valuesOf(form, p.config, "config"),
        credentials,
        ...(target.length ? { check_scope: valuesOf(form, target, "check") } : {}),
      },
    }).catch((err: Error) => {
      setError(err.message);
      setBusy(false);
    });
  };
  return (
    <Dialog open onOpenChange={(o) => !o && onBack()}>
      <DialogContent className="sm:max-w-lg">
        <form className="grid gap-5" onSubmit={submit} aria-label={`Connect ${entry.name}`}>
          <DialogHeader>
            <DialogTitle className="flex items-center gap-2.5">
              <CompanyMark id={entry.id} name={entry.name} size={24} />
              Connect {entry.name}
            </DialogTitle>
            <DialogDescription>
              {p
                ? `Syncs write to ${entry.what ? entry.what.charAt(0).toLowerCase() + entry.what.slice(1) : entry.name} in ${entry.name}. Locksmith signs in with a secret you already keep in the project and checks it before saving.`
                : `Syncing to ${entry.name} is not available yet. It is planned for a coming release.`}
            </DialogDescription>
            <DocsLink topic="integrations" />
          </DialogHeader>
          {p && auth && (
            <div className="grid max-h-[60vh] gap-5 overflow-y-auto pr-1">
              <Field>
                <FieldLabel>Project</FieldLabel>
                <Dropdown value={project} onChange={setProject} aria-label="Project">
                  {projects.map((x) => (
                    <Option key={x}>{x}</Option>
                  ))}
                </Dropdown>
                <FieldDescription>
                  The connection belongs to this project and signs in with its secrets.
                </FieldDescription>
              </Field>
              <Field>
                <FieldLabel htmlFor={`${id}-name`}>Name</FieldLabel>
                <Input
                  id={`${id}-name`}
                  name="name"
                  required
                  maxLength={100}
                  defaultValue={`${entry.name} for ${project}`}
                  key={project}
                  autoComplete="off"
                />
              </Field>
              {p.auth.length > 1 && (
                <Field>
                  <FieldLabel>Sign in with</FieldLabel>
                  <Dropdown value={method} onChange={setMethod} aria-label="Sign in with">
                    {p.auth.map((a) => (
                      <Option key={a.method} value={a.method}>
                        {a.label ?? a.method}
                      </Option>
                    ))}
                  </Dropdown>
                </Field>
              )}
              {auth.fields.map((f) =>
                f.sealed ? (
                  <Field key={`${project}.${method}.${f.name}`}>
                    <FieldLabel>{f.label}</FieldLabel>
                    {own.length === 0 ? (
                      <FieldError>
                        Add the {f.label.toLowerCase()} to {project} as a secret first.
                      </FieldError>
                    ) : (
                      <Dropdown name={`auth.${f.name}`} aria-label={f.label}>
                        {own.map((s) => (
                          <Option key={s.id} value={s.id}>
                            {s.env} / {s.name}
                          </Option>
                        ))}
                      </Dropdown>
                    )}
                    <FieldDescription>
                      {f.help ? `${f.help} ` : ""}The secret that holds it. Syncs never copy it.
                    </FieldDescription>
                  </Field>
                ) : (
                  <PlainField key={`${method}.${f.name}`} f={f} prefix="auth" id={id} />
                ),
              )}
              {p.config.map((f) => (
                <PlainField key={f.name} f={f} prefix="config" id={id} />
              ))}
              {target.map((f) => (
                <PlainField key={f.name} f={f} prefix="check" id={id} />
              ))}
              {p.docs && (
                <p className="m-0 text-[13px] text-muted-foreground">
                  <a href={p.docs} target="_blank" rel="noreferrer">
                    {entry.name} API documentation
                  </a>
                </p>
              )}
              {error && (
                <Alert variant="destructive">
                  <AlertDescription>{error}</AlertDescription>
                </Alert>
              )}
            </div>
          )}
          <DialogFooter>
            <Button type="button" variant="ghost" onClick={onBack}>
              Back
            </Button>
            {p && (
              <Button type="submit" disabled={busy || !project}>
                {busy ? "Checking…" : "Connect"}
              </Button>
            )}
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}
