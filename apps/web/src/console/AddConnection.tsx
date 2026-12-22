// Add connection: a dialog that lists every system Locksmith syncs secrets to, by category, with each company's
// mark; picking one opens that company's own dialog. A built provider's dialog asks for exactly the fields its
// manifest declares (from the API's provider list). A planned one says it is not available yet. Secret sign-in fields
// are typed and encrypted in this browser, name a secret the project already keeps, or (OAuth) sign in in a popup.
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
import { Field, FieldDescription, FieldLabel } from "@locksmith-hq/ui/field";
import { Input } from "@locksmith-hq/ui/input";
import { InputGroup, InputGroupAddon, InputGroupInput } from "@locksmith-hq/ui/input-group";
import { ToggleGroup, ToggleGroupItem } from "@locksmith-hq/ui/toggle-group";
import type { AwsRoleSetup, IntegrationProvider, NewConnection } from "@locksmith/control-plane-client";
import { SYNC_CATALOG, SYNC_CATEGORIES, SYNC_MOST_USED, providerIcon, type SyncTarget } from "@locksmith/integrations";
import { useEffect, useRef, useState, type FormEvent } from "react";
import { Dropdown, Option } from "../Dropdown";
import { AwsRoleTrust } from "./AwsRoleTrust";
import { Icon } from "./kit";
import { Modal, ModalBody, ModalDescription, ModalHeader, ModalTitle } from "./Modal";
import { send } from "./live";
import { selfHosted } from "./runtimeSettings";
import { OAuthSignIn, TokenField, signInOf } from "./TokenField";

type ProviderField = IntegrationProvider["config"][number];

/** The sign-in method a manifest gives an OAuth sign-in. */
/** Sign-ins made through the gateway (an OAuth consent, a GitHub App install): the form gets only their ref. */
const BROKERED = new Set(["oauth2", "github-app"]);
const brokered = (method: string) => BROKERED.has(method);
/** Sign-ins offered only when the install is set up for them, and then preferred: no token is kept. */
const keyless = (method: string) => brokered(method) || method === "aws-role";

/**
 * What the dialog sends: the project the connection belongs to (for a connection of the whole workspace, the one that
 * keeps its typed-in token) and the API's body for it.
 */
export type ConnectionDraft = {
  project: string;
  body: Omit<NewConnection, "project_id">;
  provider: IntegrationProvider;
};

/**
 * A company's mark in the header of a window about it. Without a mark it is the company's own initials, never those
 * of the name a user gave the connection. Decorative: the title names it.
 */
export const companyIcon = (id: string) => (
  <span className="text-foreground">
    <CompanyMark id={id} name={SYNC_CATALOG.find((t) => t.id === id)?.name ?? id} size={18} />
  </span>
);

/** A company's mark, or its initials on a tile when Simple Icons has no mark for it. Decorative: the name is beside it. */
function CompanyMark({ id, name, size = 20 }: { id: string; name: string; size?: number }) {
  const icon = providerIcon(id);
  if (icon) return <BrandIcon svg={icon.svg} mono={icon.mono} size={size} className="flex-none" data-provider={id} />;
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
  workspace = false,
  onClose,
  onConnect,
}: {
  providers: IntegrationProvider[];
  /** The projects whose connections the viewer manages. */
  projects: string[];
  /** The project to preselect, when the page is scoped to one. */
  project?: string;
  /** The viewer is a workspace owner or admin: the connection is for every project, so no project is asked. */
  workspace?: boolean;
  onClose: () => void;
  /** Makes the connection; rejects with a message to show in the dialog. */
  onConnect: (draft: ConnectionDraft) => Promise<void>;
}) {
  const [q, setQ] = useState("");
  const [picked, setPicked] = useState<Entry | null>(null);
  // Systems that connect today come first; the ones still being built wait under "Coming".
  const [which, setWhich] = useState<"ready" | "coming">("ready");
  const entries = entriesOf(providers);
  const needle = q.trim().toLowerCase();
  const coming = entries.filter((e) => !e.provider).length;
  const shown = entries.filter(
    (e) =>
      (which === "coming" ? !e.provider : !!e.provider) &&
      (!needle || e.name.toLowerCase().includes(needle) || e.category.toLowerCase().includes(needle)),
  );
  // The usual first picks, as tiles above the full list: only those this build connects, and not while searching.
  const mostUsed =
    which === "ready" && !needle
      ? SYNC_MOST_USED.map((id) => entries.find((e) => e.id === id && e.provider)).filter((e) => e !== undefined)
      : [];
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
            {coming > 0 && (
              <ToggleGroup
                type="single"
                value={which}
                onValueChange={(v) => v && setWhich(v as typeof which)}
                aria-label="Show systems"
                size="sm"
                className="w-fit"
              >
                <ToggleGroupItem value="ready">Available</ToggleGroupItem>
                <ToggleGroupItem value="coming">Coming ({coming})</ToggleGroupItem>
              </ToggleGroup>
            )}
            {shown.length === 0 && (
              <EmptyState kind="no-results" size="compact" title="No system matches">
                {which === "ready" && coming > 0 ? "Try another name, or look under Coming." : "Try another name."}
              </EmptyState>
            )}
            {mostUsed.length > 0 && (
              <section aria-label="Most used" className="grid gap-2">
                <h3 className="m-0 px-2 pt-1 text-[13px] font-semibold text-muted-foreground">Most used</h3>
                <ul className="m-0 grid list-none grid-cols-2 gap-2 p-0 sm:grid-cols-3">
                  {mostUsed.map((e) => (
                    <li key={e.id}>
                      <Button
                        type="button"
                        variant="outline"
                        className="flex h-auto w-full items-center justify-start gap-2.5 px-3 py-2.5 text-left font-medium"
                        onClick={() => setPicked(e)}
                      >
                        <CompanyMark id={e.id} name={e.name} />
                        <span className="truncate">{e.name}</span>
                      </Button>
                    </li>
                  ))}
                </ul>
              </section>
            )}
            {SYNC_CATEGORIES.map((c) => {
              const list = shown.filter((e) => e.category === c);
              if (list.length === 0) return null;
              return (
                <section key={c} aria-label={c} className="grid gap-1">
                  <h3 className="m-0 px-2 pt-1 text-[13px] font-semibold text-muted-foreground">{c}</h3>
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
          workspace={workspace}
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
  workspace,
  onBack,
  onConnect,
}: {
  entry: Entry;
  projects: string[];
  project?: string;
  workspace: boolean;
  onBack: () => void;
  onConnect: (d: ConnectionDraft) => Promise<void>;
}) {
  const p = entry.provider;
  const [project, setProject] = useState(start && projects.includes(start) ? start : (projects[0] ?? ""));
  // OAuth sign-ins offered here: only when the install has an OAuth app for the provider (set up on its gateway).
  const [oauthApp, setOAuthApp] = useState(false);
  const offersOAuth = !!p?.auth.some((a) => brokered(a.method));
  // A role sign-in (AWS) is offered only when the install's gateway has an AWS identity to be trusted.
  const offersRole = !!p?.auth.some((a) => a.method === "aws-role");
  const [awsRole, setAwsRole] = useState<AwsRoleSetup | null>(null);
  const [method, setMethodNow] = useState(p?.auth.find((a) => !keyless(a.method))?.method ?? "");
  // A method the user picked, or a form they started filling in, stays as it is when the OAuth apps answer late.
  const touched = useRef(false);
  const setMethod = (m: string) => {
    touched.current = true;
    setMethodNow(m);
  };
  useEffect(() => {
    if (!p || !offersOAuth) return;
    let live = true;
    send((r) => r.listOAuthApps())
      .then((apps) => {
        if (!live || !apps?.includes(p.id)) return;
        setOAuthApp(true);
        if (!touched.current) setMethodNow(p.auth.find((a) => brokered(a.method))!.method);
      })
      .catch(() => {});
    return () => {
      live = false;
    };
  }, [p, offersOAuth]);
  useEffect(() => {
    if (!offersRole) return;
    let live = true;
    send((r) => r.awsRole())
      .then((setup) => {
        if (!live || !setup?.available) return;
        setAwsRole(setup);
        if (!touched.current) setMethodNow("aws-role");
      })
      .catch(() => {});
    return () => {
      live = false;
    };
  }, [offersRole]);
  const methods =
    p?.auth.filter((a) => (brokered(a.method) ? oauthApp : a.method === "aws-role" ? !!awsRole : true)) ?? [];
  const auth = methods.find((a) => a.method === method) ?? methods[0];
  const tokenMethod = methods.find((a) => !keyless(a.method));
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const id = `conn-${entry.id}`;
  // The target fields the provider checks the sign-in on (a repository, a workspace): asked here so the connection
  // is tested before it is saved.
  const target = p?.scope.filter((f) => p.check_scope.includes(f.name)) ?? [];
  const submit = (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    if (!p || !auth) return;
    const form = new FormData(e.currentTarget);
    if (brokered(auth.method) && auth.fields.some((f) => f.sealed && !form.get(`auth.${f.name}.ref`))) {
      setError(
        auth.method === "github-app" ? `Install the ${entry.name} App first.` : `Sign in with ${entry.name} first.`,
      );
      return;
    }
    setBusy(true);
    setError("");
    signInOf(form, auth.fields, project)
      .then((credentials) =>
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
        }),
      )
      .catch((err: Error) => {
        setError(err.message);
        setBusy(false);
      });
  };
  return (
    <Dialog open onOpenChange={(o) => !o && onBack()}>
      <DialogContent className="sm:max-w-lg">
        <form
          className="grid gap-5"
          onSubmit={submit}
          // Typing into the form before the OAuth apps answer keeps the sign-in the user is filling in.
          onChange={() => (touched.current = true)}
          aria-label={`Connect ${entry.name}`}
        >
          <DialogHeader icon={companyIcon(entry.id)}>
            <DialogTitle>Connect {entry.name}</DialogTitle>
            <DialogDescription>
              {p
                ? `Syncs write to ${entry.what ? entry.what.charAt(0).toLowerCase() + entry.what.slice(1) : entry.name} in ${entry.name}. Locksmith checks the sign-in before saving. Your token is encrypted before it reaches Locksmith.`
                : `Syncing to ${entry.name} is not available yet. It is planned for a coming release.`}
            </DialogDescription>
            <DocsLink topic="integrations" />
          </DialogHeader>
          {p && auth && (
            <div className="grid max-h-[60vh] gap-5 overflow-y-auto pr-1">
              {workspace ? (
                <FieldDescription>Every project in this workspace can use it, including new ones.</FieldDescription>
              ) : (
                <Field>
                  <FieldLabel>Project</FieldLabel>
                  <Dropdown value={project} onChange={setProject} aria-label="Project">
                    {projects.map((x) => (
                      <Option key={x}>{x}</Option>
                    ))}
                  </Dropdown>
                  <FieldDescription>
                    Only this project can use it. A workspace owner or admin can open it to every project.
                  </FieldDescription>
                </Field>
              )}
              <Field>
                <FieldLabel htmlFor={`${id}-name`}>Name</FieldLabel>
                <Input
                  id={`${id}-name`}
                  name="name"
                  required
                  maxLength={100}
                  defaultValue={workspace ? entry.name : `${entry.name} for ${project}`}
                  key={project}
                  autoComplete="off"
                />
              </Field>
              {methods.length > 1 && (
                <Field>
                  <FieldLabel>Sign in with</FieldLabel>
                  <Dropdown value={method} onChange={setMethod} aria-label="Sign in with">
                    {methods.map((a) => (
                      <Option key={a.method} value={a.method}>
                        {a.label ?? a.method}
                      </Option>
                    ))}
                  </Dropdown>
                </Field>
              )}
              {!oauthApp && selfHosted() && p?.auth.some((a) => a.method === "github-app") && (
                <FieldDescription>
                  To connect without a token, an owner or admin can create this install's GitHub App in{" "}
                  <a href="#/settings/github-app">Settings, GitHub App</a>.
                </FieldDescription>
              )}
              {auth.method === "aws-role" && awsRole && <AwsRoleTrust setup={awsRole} provider={p.id} id={id} />}
              {auth.fields.map((f) =>
                brokered(auth.method) && f.sealed ? (
                  <div key={`${project}.${method}.${f.name}`} className="grid gap-2">
                    <OAuthSignIn
                      f={f}
                      project={project}
                      provider={p.id}
                      name={entry.name}
                      install={auth.method === "github-app"}
                    />
                    {tokenMethod && (
                      <Button
                        type="button"
                        variant="link"
                        className="h-auto justify-self-start p-0 text-[13px]"
                        onClick={() => setMethod(tokenMethod.method)}
                      >
                        Use a token instead
                      </Button>
                    )}
                  </div>
                ) : f.sealed ? (
                  <TokenField key={`${project}.${method}.${f.name}`} f={f} project={project} />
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
