// Add connection: a dialog that lists every system Locksmith syncs secrets to, by category, with each company's
// mark; picking one opens that company's own dialog. A built provider's dialog asks for exactly the fields its
// manifest declares (from the API's provider list). A planned one says it is not available yet. Secret sign-in fields
// are typed and encrypted in this browser, name a secret the project already keeps, or (OAuth) sign in in a popup.
import { DocsLink } from "./docs";
import { Badge } from "@locksmith-hq/ui/badge";
import { BrandIcon } from "@locksmith-hq/ui/brand-icon";
import { Button } from "@locksmith-hq/ui/button";
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from "@locksmith-hq/ui/collapsible";
import { EmptyState } from "@locksmith-hq/ui/empty-state";
import { Field, FieldDescription, FieldError, FieldLabel } from "@locksmith-hq/ui/field";
import { Input } from "@locksmith-hq/ui/input";
import { InputGroup, InputGroupAddon, InputGroupInput } from "@locksmith-hq/ui/input-group";
import { ToggleGroup, ToggleGroupItem } from "@locksmith-hq/ui/toggle-group";
import type {
  AwsRoleSetup,
  GcpServiceAccountSetup,
  IntegrationProvider,
  NewConnection,
} from "@locksmith/control-plane-client";
import { SYNC_CATALOG, SYNC_CATEGORIES, SYNC_MOST_USED, providerIcon, type SyncTarget } from "@locksmith/integrations";
import { ChevronRight } from "lucide-react";
import { useEffect, useRef, useState, type FormEvent } from "react";
import { Dropdown, Option } from "../Dropdown";
import { AwsRoleTrust } from "./AwsRoleTrust";
import { GcpServiceAccountTrust } from "./GcpServiceAccountTrust";
import { Icon } from "./kit";
import { FormSteps } from "./FormSteps";
import { Modal, ModalBody, ModalDescription, ModalFooter, ModalHeader, ModalTitle } from "./Modal";
import { send } from "./live";
import { selfHosted } from "./runtimeSettings";
import { OAuthSignIn, TokenField, signInOf } from "./TokenField";

type ProviderField = IntegrationProvider["config"][number];

/** Sign-ins made through the gateway (an OAuth consent, a GitHub App install): the form gets only their ref. */
const BROKERED = new Set(["oauth2", "github-app"]);
const brokered = (method: string) => BROKERED.has(method);
/** Sign-ins offered only when the install is set up for them, and then preferred: no token is kept. */
const keyless = (method: string) => brokered(method) || method === "aws-role" || method === "gcp-impersonation";

/** The choice of a global connection among the projects; no project's name starts with a space. */
const ALL = " all";

/** What the dialog sends: the project the connection is for (null: global, every project) and the API's body for it. */
export type ConnectionDraft = {
  project: string | null;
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
  /** The project whose page this is, preselected: the connection is for it unless the viewer picks otherwise. */
  project?: string;
  /**
   * The viewer is a workspace owner or admin, who makes global connections: outside a project's page always, on one
   * when they pick all projects.
   */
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
function PlainField({ f, prefix, id, error }: { f: ProviderField; prefix: string; id: string; error?: string }) {
  const name = `${prefix}.${f.name}`;
  // One with a default may be left empty: the API fills it in.
  const required = f.required && !f.default;
  const note = `${id}-${name}-note`;
  return (
    <Field data-invalid={error ? true : undefined}>
      <FieldLabel htmlFor={`${id}-${name}`} required={required}>
        {f.label}
      </FieldLabel>
      {f.choices ? (
        <Dropdown name={name} defaultValue={f.default ?? f.choices[0]} aria-required={required} aria-label={f.label}>
          {f.choices.map((c) => (
            <Option key={c}>{c}</Option>
          ))}
        </Dropdown>
      ) : (
        <Input
          id={`${id}-${name}`}
          name={name}
          required={required}
          defaultValue={f.default ?? ""}
          placeholder={f.example ?? ""}
          autoComplete="off"
          spellCheck={false}
          aria-invalid={error ? true : undefined}
          aria-describedby={error || f.help ? note : undefined}
        />
      )}
      {error ? (
        <FieldError id={note}>{error}</FieldError>
      ) : (
        f.help && <FieldDescription id={note}>{f.help}</FieldDescription>
      )}
    </Field>
  );
}

/** A setting most users keep as it is (the address of a self-managed server): shown under Advanced settings. */
const isAdvanced = (f: ProviderField) => !!f.default && !f.choices;

/**
 * Whether `v` has the form the manifest asks for, anchored as the API anchors it. Read here, not by the input's own
 * `pattern`: browsers compile that in a stricter mode that refuses a class such as `[a-z.-]`, and then ignore it.
 */
function hasForm(f: ProviderField, v: string): boolean {
  if (!f.pattern || !v) return true;
  try {
    return new RegExp(`^(?:${f.pattern})$`, "u").test(v);
  } catch {
    return true; // Not a pattern JavaScript reads: the API checks the value.
  }
}

/**
 * What is wrong with the form's text fields, by input name, said under each field. The browser's own bubble is turned
 * off (`noValidate`): it floats over the dialog and can point at a field that is scrolled out of view.
 */
function problemsOf(form: HTMLElement, labels: Map<string, ProviderField>): Record<string, string> {
  const out: Record<string, string> = {};
  for (const el of form.querySelectorAll<HTMLInputElement>("input[name]")) {
    if (el.type === "hidden" || el.disabled) continue;
    const f = labels.get(el.name);
    const label = f?.label ?? "Name";
    if (el.required && !el.value.trim()) out[el.name] = `${label} is required.`;
    else if (f && !hasForm(f, el.value.trim()))
      out[el.name] = `${label} does not have the expected form${f?.example ? `, such as ${f.example}` : ""}.`;
  }
  return out;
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
  // A connection is global or one project's, never an environment's. The workspace's own page adds global ones only.
  const asks = !workspace || !!start;
  const home = !asks || project === ALL ? null : project;
  // OAuth sign-ins offered here: only when the install has an OAuth app for the provider (set up on its gateway).
  const [oauthApp, setOAuthApp] = useState(false);
  const offersOAuth = !!p?.auth.some((a) => brokered(a.method));
  // A role sign-in (AWS) is offered only when the install's gateway has an AWS identity to be trusted.
  const offersRole = !!p?.auth.some((a) => a.method === "aws-role");
  const [awsRole, setAwsRole] = useState<AwsRoleSetup | null>(null);
  // The same for Google Cloud: the gateway's own Google identity makes tokens for the customer's service account.
  const offersImpersonation = !!p?.auth.some((a) => a.method === "gcp-impersonation");
  const [gcpAccount, setGcpAccount] = useState<GcpServiceAccountSetup | null>(null);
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
  useEffect(() => {
    if (!offersImpersonation) return;
    let live = true;
    send((r) => r.gcpServiceAccount())
      .then((setup) => {
        if (!live || !setup?.available) return;
        setGcpAccount(setup);
        if (!touched.current) setMethodNow("gcp-impersonation");
      })
      .catch(() => {});
    return () => {
      live = false;
    };
  }, [offersImpersonation]);
  const offered = (m: string) =>
    brokered(m) ? oauthApp : m === "aws-role" ? !!awsRole : m === "gcp-impersonation" ? !!gcpAccount : true;
  const methods = p?.auth.filter((a) => offered(a.method)) ?? [];
  const auth = methods.find((a) => a.method === method) ?? methods[0];
  const tokenMethod = methods.find((a) => !keyless(a.method));
  // Whose sign-in window opens: Microsoft for Azure Key Vault, otherwise the provider itself.
  const signInName = auth?.label?.match(/^Sign in with (.+)$/)?.[1] ?? entry.name;
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  // What is wrong with each field, by input name; a field's message goes when the field changes.
  const [problems, setProblems] = useState<Record<string, string>>({});
  const [advanced, setAdvanced] = useState(false);
  const id = `conn-${entry.id}`;
  const check = (step: HTMLElement) => {
    if (!p || !auth) return false;
    const labels = new Map<string, ProviderField>([
      ...auth.fields.flatMap((f): [string, ProviderField][] => [
        [`auth.${f.name}`, f],
        [`auth.${f.name}.typed`, f],
      ]),
      ...p.config.map((f): [string, ProviderField] => [`config.${f.name}`, f]),
    ]);
    const wrong = problemsOf(step, labels);
    setProblems(wrong);
    if (Object.keys(wrong).length === 0) return true;
    setError("");
    // Open before the wrong field takes the focus.
    if (p.config.some((f) => isAdvanced(f) && `config.${f.name}` in wrong)) setAdvanced(true);
    return false;
  };
  const submit = (e: FormEvent<HTMLFormElement>) => {
    if (!p || !auth) return;
    const form = new FormData(e.currentTarget);
    if (brokered(auth.method) && auth.fields.some((f) => f.sealed && !form.get(`auth.${f.name}.ref`))) {
      setError(
        auth.method === "github-app" ? `Install the ${entry.name} App first.` : `Sign in with ${signInName} first.`,
      );
      return;
    }
    setBusy(true);
    setError("");
    signInOf(form, auth.fields, home)
      .then((credentials) =>
        onConnect({
          project: home,
          provider: p,
          body: {
            name: String(form.get("name") ?? "").trim(),
            provider: p.id,
            auth_method: auth.method,
            config: valuesOf(form, p.config, "config"),
            credentials,
          },
        }),
      )
      .catch((err: Error) => {
        setError(err.message);
        setBusy(false);
      });
  };
  const basic = p?.config.filter((f) => !isAdvanced(f)) ?? [];
  const more = p?.config.filter(isAdvanced) ?? [];
  // A sign-in that trusts this install's own cloud identity: its instructions come first, then what they made.
  const trusts = auth?.method === "aws-role" || auth?.method === "gcp-impersonation";
  // Counted over every sign-in the provider has, so picking another never moves a step already filled in.
  const detailCount = (asks ? 2 : 1) + basic.length + (more.length ? 1 : 0);
  const signInCount = ((p?.auth.length ?? 0) > 1 ? 1 : 0) + Math.max(0, ...(p?.auth.map((a) => a.fields.length) ?? []));
  // A provider that can trust it keeps its steps even before the gateway says so: the form must not change shape then.
  const short = !offersRole && !offersImpersonation && detailCount + signInCount <= 4;
  const title = <ModalTitle>Connect {entry.name}</ModalTitle>;
  // The project comes before the sign-in: a stored token is only for the project's connections, or for global ones.
  // Where a sync writes (a repository, a vault) is never asked here: a connection is only a sign-in.
  const details = p && (
    <>
      {asks && (
        <Field>
          <FieldLabel required>Project</FieldLabel>
          <Dropdown
            aria-required
            value={project}
            onChange={(x) => {
              setProject(x);
              // The name starts again from the new project's default.
              setProblems(({ name: _, ...rest }) => rest);
            }}
            aria-label="Project"
          >
            {projects.map((x) => (
              <Option key={x}>{x}</Option>
            ))}
            {workspace && <Option value={ALL}>All projects</Option>}
          </Dropdown>
          <FieldDescription>
            {home === null
              ? "Every project can use it, in any environment."
              : workspace
                ? "Only this project can use it, in any of its environments."
                : "Only this project can use it until an admin shares it."}
          </FieldDescription>
        </Field>
      )}
      <Field data-invalid={problems.name ? true : undefined}>
        <FieldLabel required htmlFor={`${id}-name`}>
          Name
        </FieldLabel>
        <Input
          id={`${id}-name`}
          name="name"
          required
          maxLength={100}
          defaultValue={home === null ? entry.name : `${entry.name} for ${home}`}
          key={project}
          autoComplete="off"
          aria-invalid={problems.name ? true : undefined}
          aria-describedby={problems.name ? `${id}-name-note` : undefined}
        />
        {problems.name && <FieldError id={`${id}-name-note`}>{problems.name}</FieldError>}
      </Field>
    </>
  );
  const settings = p && (
    <>
      {basic.map((f) => (
        <PlainField key={f.name} f={f} prefix="config" id={id} error={problems[`config.${f.name}`]} />
      ))}
      {more.length > 0 && (
        <Collapsible open={advanced} onOpenChange={setAdvanced}>
          <CollapsibleTrigger asChild>
            <Button type="button" variant="link" className="h-auto p-0 text-[13px]">
              <ChevronRight aria-hidden="true" className={advanced ? "rotate-90" : ""} />
              Advanced settings
            </Button>
          </CollapsibleTrigger>
          {/* Kept in the form while closed, so what was typed is still sent. */}
          <CollapsibleContent forceMount className="grid gap-5 pt-3 data-[state=closed]:hidden">
            {more.map((f) => (
              <PlainField key={f.name} f={f} prefix="config" id={id} error={problems[`config.${f.name}`]} />
            ))}
          </CollapsibleContent>
        </Collapsible>
      )}
    </>
  );
  const credentials =
    p &&
    auth?.fields.map((f) =>
      brokered(auth.method) && f.sealed ? (
        <div key={`${home}.${method}.${f.name}`} className="grid gap-2">
          <OAuthSignIn f={f} project={home} provider={p.id} name={signInName} install={auth.method === "github-app"} />
          {tokenMethod && (
            <Button
              type="button"
              variant="link"
              className="h-auto justify-self-start p-0 text-[13px]"
              onClick={() => setMethod(tokenMethod.method)}
            >
              {tokenMethod.method === "oauth2-client-credentials"
                ? "Use an app registration instead"
                : "Use a token instead"}
            </Button>
          )}
        </div>
      ) : f.sealed ? (
        <TokenField key={`${home}.${method}.${f.name}`} f={f} project={home} error={problems[`auth.${f.name}.typed`]} />
      ) : (
        <PlainField key={`${method}.${f.name}`} f={f} prefix="auth" id={id} error={problems[`auth.${f.name}`]} />
      ),
    );
  const signIn = p && auth && (
    <>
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
      {auth.method === "aws-role" && awsRole && <AwsRoleTrust setup={awsRole} provider={p.id} id={id} />}
      {auth.method === "gcp-impersonation" && gcpAccount && <GcpServiceAccountTrust setup={gcpAccount} id={id} />}
      {!trusts && credentials}
      {!oauthApp && selfHosted() && p.auth.some((a) => a.method === "github-app") && (
        <FieldDescription>
          To connect without a token, an owner or admin can create this install's GitHub App in{" "}
          <a href="#/settings/github-app">Settings, GitHub App</a>.
        </FieldDescription>
      )}
    </>
  );
  return (
    <Modal onClose={onBack}>
      {p && auth ? (
        <FormSteps
          label={`Connect ${entry.name}`}
          icon={companyIcon(entry.id)}
          header={
            <>
              {title}
              <ModalDescription>
                {!asks
                  ? "Every project in this workspace can use it, including new ones."
                  : "Locksmith checks the sign-in before it saves the connection."}
              </ModalDescription>
              <DocsLink topic="integrations" />
            </>
          }
          submit="Connect"
          busy={busy}
          busyLabel="Checking…"
          disabled={asks && !project}
          error={error}
          cancel="Back"
          onSubmit={submit}
          onChange={(e) => {
            const { name } = e.target as unknown as HTMLInputElement;
            // Typing a sign-in before the OAuth apps answer keeps the one the user is filling in.
            if (name?.startsWith("auth.")) touched.current = true;
            if (name in problems) setProblems(({ [name]: _, ...rest }) => rest);
          }}
          steps={
            short
              ? [
                  {
                    name: "Connection",
                    check,
                    body: (
                      <>
                        {details}
                        {settings}
                        {signIn}
                      </>
                    ),
                  },
                ]
              : [
                  ...(detailCount > 4
                    ? [
                        { name: "Details", check, body: details },
                        { name: "Settings", check, body: settings },
                      ]
                    : [
                        {
                          name: "Details",
                          check,
                          body: (
                            <>
                              {details}
                              {settings}
                            </>
                          ),
                        },
                      ]),
                  { name: "Sign-in", check, body: signIn },
                  ...(trusts
                    ? [{ name: auth.method === "aws-role" ? "Role" : "Service account", check, body: credentials }]
                    : []),
                ]
          }
        />
      ) : (
        <>
          <ModalHeader icon={companyIcon(entry.id)}>
            {title}
            <ModalDescription>
              Syncing to {entry.name} is not available yet. It is planned for a coming release.
            </ModalDescription>
            <DocsLink topic="integrations" />
          </ModalHeader>
          <ModalFooter>
            <Button type="button" variant="outline" onClick={onBack}>
              Back
            </Button>
          </ModalFooter>
        </>
      )}
    </Modal>
  );
}
