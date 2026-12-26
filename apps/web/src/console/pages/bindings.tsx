// Gateway bindings (GW-1): which secret the cloud gateway may send to which upstream, and how it injects it.
// Owners and admins change them; the gateway reads a change within 10 seconds. A binding never holds a secret
// value: the value field says where `{secret}` goes.
import { Badge } from "@locksmith-hq/ui/badge";
import { Button } from "@locksmith-hq/ui/button";
import { CodeBlock, CodeBlockContent, CodeBlockHeader, CodeBlockTitle } from "@locksmith-hq/ui/code-block";
import { ConfirmDialog } from "@locksmith-hq/ui/confirm-dialog";
import {
  Field,
  FieldContent,
  FieldDescription,
  FieldError,
  FieldLabel,
  FieldLegend,
  FieldSet,
  FieldTitle,
} from "@locksmith-hq/ui/field";
import { FilterBar, type FilterValue } from "@locksmith-hq/ui/filter-bar";
import { Input } from "@locksmith-hq/ui/input";
import { InputGroup, InputGroupAddon, InputGroupInput, InputGroupText } from "@locksmith-hq/ui/input-group";
import { Item, ItemActions } from "@locksmith-hq/ui/item";
import { RadioGroup, RadioGroupItem } from "@locksmith-hq/ui/radio-group";
import { RowActions } from "@locksmith-hq/ui/row-actions";
import {
  Sheet,
  SheetBody,
  SheetContent,
  SheetDescription,
  SheetFooter,
  SheetHeader,
  SheetTitle,
} from "@locksmith-hq/ui/sheet";
import { Switch } from "@locksmith-hq/ui/switch";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@locksmith-hq/ui/table";
import { ToggleGroup, ToggleGroupItem } from "@locksmith-hq/ui/toggle-group";
import { Database, KeyRound, Server, ShieldCheck, Sparkles } from "lucide-react";
import { type KindIconComponent, kindIconFor } from "@locksmith-hq/ui/kind-icon";
import { BrandIcon } from "@locksmith-hq/ui/brand-icon";
import { providerIcon } from "@locksmith/integrations";
import { useEffect, useState } from "react";
import { Dropdown, Option } from "../../Dropdown";
import { TestCloudRole, TestGcpAccess } from "../CloudRole";
import { TestDatabase } from "../DatabaseTest";
import { DatabaseAddress, DatabaseOptions, DatabaseUser } from "../DatabaseFields";
import { FormSteps } from "../FormSteps";
import { KeyField, ServerFields } from "../SshFields";
import { Modal, ModalDescription, ModalTitle } from "../Modal";
import { learnNew, send, write } from "../live";
import { setting } from "../runtimeSettings";
import { can } from "../permissions";
import { Empty, Head, Icon, NOW, ago, type PageProps, type Pages, warn } from "../kit";
import {
  AUTH,
  type Binding,
  type BindingKind,
  type Domain,
  domainFields,
  domainOf,
  domainsOf,
  domainUsage,
  signInOf,
  type FieldName,
  type Fields,
  type Guess,
  blankFields,
  fieldsOf,
  guessFor,
  kindLabel,
  nameFromHost,
  pairFor,
  problems,
  providerName,
  HEADER_AUTH,
  secretsOf,
  sourceLabel,
  domainMatches,
  domainSources,
  domainMark,
  faviconUrl,
  isInternalHost,
  specOf,
  uniqueName,
  useBindings,
  withAuth,
} from "./bindings-data";
import { type Secret, label, useReqs, useSecrets } from "./gateway-data";
import { CATALOG_LOGOS } from "./mcp-logo";
import { SecretPicker } from "./secret-picker";

// MCP servers are connected on their own page (MCP servers), with rules per tool: the API refuses a new `mcp` binding.
const ORDER: BindingKind[] = ["http", "git", "pg", "aws"];
/** What a cloud role signs in to. */
const CLOUDS: BindingKind[] = ["aws", "gcp"];
const KIND_ICON: Record<BindingKind, KindIconComponent> = {
  http: kindIconFor("http"),
  mcp: kindIconFor("mcp"),
  git: kindIconFor("git"),
  aws: kindIconFor("aws"),
  gcp: kindIconFor("aws"),
  ssh: Server,
  pg: Database,
};
const BindingIcon = ({ kind, className }: { kind: BindingKind; className?: string }) => {
  const I = KIND_ICON[kind];
  return <I className={className} />;
};
const KIND_ABOUT: Record<BindingKind, string> = {
  http: "Any https API, like Stripe or Jira.",
  mcp: "A remote MCP server agents use as tools.",
  git: "Clone, fetch or push repositories.",
  aws: "Short-lived credentials from a role.",
  ssh: "Logins to one server as one user.",
  pg: "Queries on one database as one user.",
  gcp: "Google APIs, through a workload identity provider.",
};

/** A binding's kind as one row, where the kind cannot change. */
function KindRow({ kind, where }: { kind: BindingKind; where?: string }) {
  const I = KIND_ICON[kind];
  return (
    <Item variant="outline" className="flex-nowrap gap-3 px-3 py-2.5">
      <span className="flex size-8 shrink-0 items-center justify-center rounded-md bg-muted text-muted-foreground">
        <I className="size-4" />
      </span>
      <span className="grid min-w-0 flex-1 gap-0.5">
        <span className="truncate text-sm font-medium">{where ?? kindLabel(kind)}</span>
        <span className="truncate text-xs text-muted-foreground">
          {where
            ? `${kindLabel(kind)}. The address is the domain's.`
            : `${KIND_ABOUT[kind]} Set when the binding was made.`}
        </span>
      </span>
    </Item>
  );
}

/** A username or client id: typed in, from another secret, or (username) from the key itself. */
function PartField<T extends string>({
  id,
  label: name,
  from,
  froms,
  onFrom,
  value,
  onValue,
  placeholder,
  secretId,
  onSecret,
  secrets,
  error,
  hint,
}: {
  id: string;
  label: string;
  from: T;
  froms: [T, string][];
  onFrom: (v: T) => void;
  value: string;
  onValue: (v: string) => void;
  placeholder: string;
  secretId: string;
  onSecret: (id: string) => void;
  secrets: Secret[];
  error?: string;
  hint?: string;
}) {
  return (
    <Field data-invalid={!!error || undefined}>
      <div className="flex flex-wrap items-center justify-between gap-2">
        <FieldLabel htmlFor={id} id={`${id}-label`} required={from !== "split"}>
          {name}
        </FieldLabel>
        <ToggleGroup
          type="single"
          size="sm"
          value={from}
          onValueChange={(v) => {
            if (!v) return;
            onFrom(v as T);
            if (v === "secret" && !secretId && secrets[0]) onSecret(secrets[0].id);
          }}
          aria-label={`${name} comes from`}
        >
          {froms.map(([v, l]) => (
            <ToggleGroupItem key={v} value={v}>
              {l}
            </ToggleGroupItem>
          ))}
        </ToggleGroup>
      </div>
      {from === "value" && (
        <Input
          id={id}
          aria-required
          className="mono"
          value={value}
          placeholder={placeholder}
          spellCheck={false}
          autoComplete="off"
          aria-invalid={!!error || undefined}
          onChange={(e) => onValue(e.target.value)}
        />
      )}
      {from === "secret" && (
        <Dropdown id={id} aria-required aria-label={name} value={secretId || undefined} onChange={onSecret}>
          {secrets.map((x) => (
            <Option key={x.id} value={x.id}>
              {`${x.name} · ${x.project}/${x.env}`}
            </Option>
          ))}
        </Dropdown>
      )}
      {error ? <FieldError>{error}</FieldError> : hint && <FieldDescription>{hint}</FieldDescription>}
    </Field>
  );
}

/** A text field with its label, an optional hint and its problem once the person tried to save. */
function TextField({
  id,
  label: name,
  hint,
  error,
  value,
  onChange,
  placeholder,
  mono = true,
  required,
}: {
  id: string;
  label: string;
  hint?: React.ReactNode;
  error?: string;
  value: string;
  onChange: (v: string) => void;
  placeholder?: string;
  mono?: boolean;
  /** Must be filled in: a star follows the label. */
  required?: boolean;
}) {
  return (
    <Field data-invalid={!!error || undefined}>
      <FieldLabel htmlFor={id} required={required}>
        {name}
      </FieldLabel>
      <Input
        id={id}
        aria-required={required}
        className={mono ? "mono" : undefined}
        value={value}
        placeholder={placeholder}
        spellCheck={false}
        autoComplete="off"
        aria-invalid={!!error || undefined}
        onChange={(e) => onChange(e.target.value)}
      />
      {error ? <FieldError>{error}</FieldError> : hint && <FieldDescription>{hint}</FieldDescription>}
    </Field>
  );
}

/** Choice cards: a radio per option, title and one line each. */
function Cards<T extends string>({
  name,
  value,
  onChange,
  options,
}: {
  name: string;
  value: T;
  onChange: (v: T) => void;
  options: { id: T; title: string; about: string; icon?: KindIconComponent; soon?: boolean }[];
}) {
  return (
    <RadioGroup value={value} onValueChange={(v) => onChange(v as T)} aria-label={name} className="grid-cols-2">
      {options.map((o) => {
        const off = o.soon;
        const I = o.icon;
        return (
          <FieldLabel key={o.id} htmlFor={`${name}-${o.id}`}>
            <Field orientation="horizontal" data-disabled={off || undefined}>
              <FieldContent>
                <FieldTitle>
                  {I && <I className="size-4 text-muted-foreground" />}
                  {o.title}
                  {o.soon && (
                    <Badge variant="outline" className="ml-auto">
                      Soon
                    </Badge>
                  )}
                </FieldTitle>
                <FieldDescription>{o.about}</FieldDescription>
              </FieldContent>
              <RadioGroupItem value={o.id} id={`${name}-${o.id}`} disabled={off} />
            </Field>
          </FieldLabel>
        );
      })}
    </RadioGroup>
  );
}

/** What the gateway will do with these fields, in a few sentences and the header the upstream receives. */
function Summary({ f, secret, nameOf }: { f: Fields; secret: string; nameOf: (id: string) => string }) {
  const shown = f.template.replace("{secret}", `‹${secret}›`);
  const lines: string[] = [];
  let request: string | null = null;
  if (f.kind === "http") {
    const o = f.origin.replace(/\/$/, "") || "https://…";
    const user =
      f.userFrom === "split"
        ? `‹user part of ${secret}›`
        : f.userFrom === "secret"
          ? `‹${nameOf(f.userSecretId)}›`
          : f.username.trim() || "username";
    const key = f.userFrom === "split" ? `‹password part of ${secret}›` : `‹${secret}›`;
    const client = f.clientFrom === "secret" ? `‹${nameOf(f.clientSecretId)}›` : f.clientId.trim() || "client id";
    let tokenHost = "the token endpoint";
    try {
      tokenHost = new URL(f.tokenUrl).host || tokenHost;
    } catch {
      // keep the words
    }
    request =
      f.auth === "basic"
        ? `GET ${o}/…\nAuthorization: Basic base64(${user}:${key})`
        : f.auth === "query"
          ? `GET ${o}/…?${f.param.trim() || "param"}=‹${secret}›`
          : f.auth === "oauth"
            ? `POST ${f.tokenUrl.trim() || "https://…/token"}\nAuthorization: Basic base64(${client}:‹${secret}›)\n\nGET ${o}/…\nAuthorization: Bearer ‹token from ${tokenHost}›`
            : `GET ${o}/…\n${f.header || "Header"}: ${shown}`;
    const others = [
      f.auth === "basic" && f.userFrom === "secret" && f.userSecretId ? nameOf(f.userSecretId) : null,
      f.auth === "oauth" && f.clientFrom === "secret" && f.clientSecretId ? nameOf(f.clientSecretId) : null,
    ].filter((x): x is string => !!x);
    lines.push(
      others.length
        ? `Agents with a grant on ${secret} and on ${others.join(" and ")} can call ${o}.`
        : `Agents with a grant on ${secret} can call ${o}.`,
    );
    if (f.auth === "oauth")
      lines.push(`Locksmith gets a token from ${tokenHost} and reuses it until it is about to expire.`);
    lines.push("Locksmith adds the key and checks replies for it. Agents never see it.");
    lines.push("Calls with this key to any other address are refused.");
  } else if (f.kind === "mcp") {
    request = `POST ${f.url || "https://…"}\n${f.header || "Header"}: ${shown}`;
    lines.push(`Agents reach this server through Locksmith at /mcp/upstream/${f.name || "<name>"}.`);
    lines.push(
      {
        hide: "Tools without a rule stay hidden until you allow them.",
        allow: "Every tool is allowed until you add a rule.",
        deny: "Tools are listed, but calls are refused until you allow them.",
        hold: "Each call to a tool without a rule waits for approval.",
      }[f.decision],
    );
  } else if (f.kind === "git") {
    const where = `${f.host || "host"}/${f.repoPrefix.replace(/^\/+|\/+$/g, "") || "owner"}`;
    lines.push(`Agents can clone and fetch ${where}${f.push ? ", and push to it" : ""}.`);
    lines.push(`Locksmith sends ${secret} as the password over https. The agent never sees it.`);
    if (!f.push) lines.push("Pushing is refused.");
  } else if (f.kind === "ssh") {
    const who = `${f.login.trim() || "a user"} on ${f.host.trim() || "the server"}`;
    lines.push(`Agents log in as ${who} with smith ssh.`);
    lines.push("Locksmith signs each login after the server proves which one it is. The key never reaches the agent.");
    lines.push("The session runs straight from the agent's machine to the server, so Locksmith does not see it.");
  } else if (f.kind === "pg") {
    const where = `${f.database.trim() || "the database"} on ${f.host.trim() || "the server"}`;
    lines.push(`Agents query ${where} as ${f.login.trim() || "its user"}. They ask for it as ${f.name || "its name"}.`);
    lines.push(f.readOnly ? "Queries that change data are refused." : "Agents can change whatever this user can.");
    lines.push(`Locksmith signs in with ${secret}. The agent never sees it.`);
  } else if (f.kind === "gcp") {
    const as = f.account.trim();
    lines.push(`Locksmith signs in to Google Cloud${as ? ` as ${as}` : ""} with its own identity. No key is stored.`);
    lines.push("It adds a token to each call to a Google API.");
    lines.push(
      f.vend
        ? "Agents with a grant that allows delegation can also get a token that expires within the hour. It can do everything the service account can, and limits by method, host or path do not apply to it."
        : "No Google credential reaches the agent.",
    );
  } else {
    const role = `${f.roleArn.trim() || "the role"} in ${f.region || "the region"}`;
    lines.push(
      f.cloudRole
        ? `Locksmith assumes ${role} with its own identity. No access key is stored.`
        : `Locksmith uses ${secret} to assume ${role}.`,
    );
    lines.push(
      f.vend
        ? "Agents get credentials that expire within the hour. The long-lived keys never leave Locksmith."
        : "Locksmith signs each AWS call for the agent. No AWS credential reaches the agent.",
    );
  }
  return (
    <section aria-label="What happens" className="grid gap-3 rounded-lg border bg-muted/40 p-3">
      <h3 className="flex items-center gap-2 text-sm font-semibold">
        <ShieldCheck className="size-4 text-primary" />
        What happens
      </h3>
      {request && (
        <CodeBlock size="sm" className="rounded-md border bg-background">
          <CodeBlockHeader>
            <CodeBlockTitle>The upstream receives</CodeBlockTitle>
          </CodeBlockHeader>
          <CodeBlockContent wrap>{request}</CodeBlockContent>
        </CodeBlock>
      )}
      <ul className="grid list-disc gap-1 pl-5 text-[13px] text-muted-foreground">
        {lines.map((l) => (
          <li key={l}>{l}</li>
        ))}
        {f.kind !== "http" && <li>Agents still need a grant on the secret.</li>}
      </ul>
    </section>
  );
}

/** The add and edit panel. The kind is fixed once a binding exists. */
function BindingPanel({
  start,
  editing,
  taken,
  at,
  bound = [],
  onSave,
  onClose,
}: {
  start: Fields;
  editing: boolean;
  taken: string[];
  /** Adding a secret to this domain: its kind and address are fixed. */
  at?: { label: string; fields: Partial<Fields> };
  /** Secrets already bound in this kind: the gateway takes one binding per secret in each kind. */
  bound?: string[];
  onSave: (f: Fields) => void;
  onClose: () => void;
}) {
  const [secs] = useSecrets();
  const [reqs] = useReqs();
  // Hosts each secret was sent to, for the guess: the gateway's request log, now that there is no hosts list.
  const sent = reqs.filter((r) => r.result === "Allowed" && r.host);
  const hosts = [...new Set(sent.map((r) => r.host))].map((host) => ({
    host,
    names: sent.filter((r) => r.host === host).map((r) => r.name),
  }));
  const [f, setF] = useState(start);
  // The fields of the steps the user tried to leave.
  const [tried, setTried] = useState<FieldName[]>([]);
  const [named, setNamed] = useState(editing);
  const [guess, setGuess] = useState<Guess | null>(null);
  const set = (p: Partial<Fields>) => setF((x) => ({ ...x, ...p }));
  const secret = secs.find((s) => s.id === f.secretId);
  const errs = problems(f);
  const err = (k: FieldName) => (tried.includes(k) ? errs[k] : undefined);
  const title = editing ? `Edit ${start.name}` : at ? `Add a secret to ${at.label}` : "Add a binding";
  // A cloud role has nothing to send to another kind of domain, and Google Cloud takes nothing else.
  const fits = (s: Secret) =>
    !at?.fields.kind || (s.cloudRole ? CLOUDS.includes(at.fields.kind) : at.fields.kind !== "gcp");
  const offered = secs.filter((s) => !bound.includes(s.id) && fits(s));
  const valued = secs.filter((s) => s.id !== f.secretId && !s.cloudRole);

  const nameOf = (id: string) => secs.find((x) => x.id === id)?.name ?? "a secret";
  const pick = (s: Secret) => {
    // Which cloud a role is in shows only when its name says so; the next step asks.
    const cloud = /gcp|google/i.test(s.name) ? "gcp" : "aws";
    let g: Guess | null = s.cloudRole
      ? { from: cloud === "gcp" ? "its name" : "AWS", kind: cloud, name: cloud, patch: { kind: cloud } }
      : guessFor(s.name, hosts);
    // A sibling saved apart (JIRA_TOKEN with JIRA_USER, X_CLIENT_SECRET with X_CLIENT_ID) means Basic or OAuth.
    const catalog = g?.patch.header !== undefined;
    const pair = catalog || s.cloudRole ? null : pairFor(s, secs);
    if (pair && !editing)
      g = {
        from: pair.other.name,
        kind: "http",
        name: g?.name ?? nameFromHost(pair.other.name.split("_")[0]?.toLowerCase() ?? ""),
        patch: {
          ...g?.patch,
          kind: "http",
          ...(pair.kind === "basic"
            ? { auth: "basic", userFrom: "secret", userSecretId: pair.other.id }
            : { auth: "oauth", clientFrom: "secret", clientSecretId: pair.other.id }),
        },
      };
    setGuess(g);
    setF((x) => {
      // On a domain, its kind and address win over a guess.
      const next = {
        ...x,
        secretId: s.id,
        cloudRole: !!s.cloudRole,
        ...(g && !editing ? g.patch : {}),
        ...at?.fields,
      };
      if (!named) next.name = uniqueName(at ? `${g?.name ?? next.name}-${s.env}` : (g?.name ?? next.name), taken);
      return next;
    });
  };
  const setOrigin = (rest: string) => {
    const v = rest.trim().replace(/^https?:\/\//i, "");
    const origin = `https://${v}`;
    setF((x) => {
      const auto = nameFromHost(v.split(/[/:]/)[0] ?? "");
      return { ...x, origin, ...(!named && auto ? { name: uniqueName(auto, taken) } : {}) };
    });
  };
  /** A step is done when none of its own fields has a problem; from the first try on, problems show as they are. */
  const passes =
    (...names: FieldName[]) =>
    () => {
      const now = problems(f);
      if (!names.some((k) => now[k])) return true;
      setTried((t) => [...new Set([...t, ...names])]);
      return false;
    };
  const authed = f.kind === "http" || f.kind === "mcp";

  return (
    <Modal onClose={onClose} wide>
      <FormSteps
        label={title}
        icon={editing && <BindingIcon kind={f.kind} />}
        header={
          <>
            <ModalTitle>{title}</ModalTitle>
            <ModalDescription>
              Tell Locksmith where a secret may go and how to sign in with it. Agents never see the value.
            </ModalDescription>
          </>
        }
        submit={editing ? "Save changes" : at ? "Add secret" : "Add binding"}
        editing={editing}
        onSubmit={() => onSave(f)}
        steps={[
          {
            name: "Secret",
            check: passes("secret"),
            body: (
              <Field data-invalid={!!err("secret") || undefined}>
                <FieldLabel required id="binding-secret">
                  Secret
                </FieldLabel>
                <SecretPicker
                  chosen={secret}
                  offered={offered}
                  onPick={pick}
                  onClear={() => {
                    set({ secretId: "" });
                    setGuess(null);
                  }}
                  autoFocus
                />
                {err("secret") ? (
                  <FieldError>{err("secret")}</FieldError>
                ) : (
                  !secret && (
                    <FieldDescription>We fill in the next steps when we can tell where it goes.</FieldDescription>
                  )
                )}
                {guess && secret && !editing && (
                  <FieldDescription className="flex items-center gap-1.5">
                    <Sparkles className="size-3.5 text-primary" />
                    Filled in from {guess.from}. Check it in the next steps.
                  </FieldDescription>
                )}
              </Field>
            ),
          },
          {
            name: "Destination",
            check: passes(
              "origin",
              "host",
              "repos",
              "role",
              "region",
              "provider",
              "account",
              "port",
              ...(f.kind === "pg" ? [] : ["login" as const]),
              "hostKey",
              "publicKey",
              "database",
            ),
            body: (
              <>
                {editing || at ? (
                  <Field>
                    <FieldLabel>Connects to</FieldLabel>
                    <KindRow kind={f.kind} where={at?.label} />
                  </Field>
                ) : (
                  <FieldSet>
                    <FieldLegend variant="label">Connects to</FieldLegend>
                    <Cards
                      name="kind"
                      value={f.kind}
                      onChange={(kind) =>
                        // A name nobody typed follows the cloud.
                        set({
                          kind,
                          ...(kind === "pg" && f.kind !== "pg" ? { host: "", port: "5432" } : {}),
                          ...(kind === "git" && f.kind === "pg" ? { host: "github.com" } : {}),
                          ...(f.cloudRole && !named ? { name: uniqueName(kind, taken) } : {}),
                        })
                      }
                      options={(f.cloudRole ? CLOUDS : ORDER).map((id) => ({
                        id,
                        title: kindLabel(id),
                        about: KIND_ABOUT[id],
                        icon: KIND_ICON[id],
                      }))}
                    />
                    {f.cloudRole ? (
                      <FieldDescription>
                        The secret is a cloud role: it has no value to send, so it only signs in to a cloud.
                      </FieldDescription>
                    ) : (
                      <FieldDescription>
                        An MCP server? Connect it under <a href="#/access/mcp-servers">Smith MCP</a>, where you choose
                        which agents may use which tools.
                      </FieldDescription>
                    )}
                  </FieldSet>
                )}

                {f.kind === "http" && !at && (
                  <Field data-invalid={!!err("origin") || undefined}>
                    <FieldLabel required htmlFor="binding-origin">
                      Address
                    </FieldLabel>
                    <InputGroup>
                      <InputGroupAddon>
                        <InputGroupText>https://</InputGroupText>
                      </InputGroupAddon>
                      <InputGroupInput
                        aria-required
                        id="binding-origin"
                        className="mono"
                        placeholder="api.example.com"
                        spellCheck={false}
                        autoComplete="off"
                        aria-invalid={!!err("origin") || undefined}
                        value={f.origin.replace(/^https:\/\//i, "")}
                        onChange={(e) => setOrigin(e.target.value)}
                      />
                    </InputGroup>
                    {err("origin") ? (
                      <FieldError>{err("origin")}</FieldError>
                    ) : (
                      <FieldDescription>The API host. Every path on it is covered.</FieldDescription>
                    )}
                  </Field>
                )}
                {f.kind === "mcp" && !at && (
                  <TextField
                    id="binding-url"
                    required
                    label="Server URL"
                    placeholder="https://mcp.example.com/mcp"
                    value={f.url}
                    error={err("origin")}
                    onChange={(url) => set({ url })}
                  />
                )}
                {f.kind === "git" && (
                  <div className="grid gap-4 sm:grid-cols-2">
                    {!at && (
                      <TextField
                        id="binding-host"
                        required
                        label="Host"
                        placeholder="github.com"
                        value={f.host}
                        error={err("host")}
                        onChange={(host) => set({ host })}
                      />
                    )}
                    <TextField
                      id="binding-repos"
                      required
                      label="Repositories"
                      placeholder="owner or owner/repo"
                      value={f.repoPrefix}
                      error={err("repos")}
                      onChange={(repoPrefix) => set({ repoPrefix })}
                    />
                  </div>
                )}
                {f.kind === "ssh" && (
                  <>
                    <ServerFields id="binding" f={f} set={set} err={err} />
                    <KeyField
                      id="binding-host-key"
                      label="Server key"
                      value={f.hostKey}
                      error={err("hostKey")}
                      onChange={(hostKey) => set({ hostKey })}
                    />
                    <KeyField
                      id="binding-login-key"
                      label="Login key (public half)"
                      value={f.publicKey}
                      error={err("publicKey")}
                      onChange={(publicKey) => set({ publicKey })}
                    />
                  </>
                )}
                {f.kind === "pg" && <DatabaseAddress id="binding" f={f} set={set} err={err} />}
                {f.kind === "aws" && (
                  <div className="grid gap-4 sm:grid-cols-[1fr_9rem]">
                    <TextField
                      id="binding-role"
                      required
                      label="Role ARN"
                      placeholder="arn:aws:iam::123456789012:role/deploy"
                      value={f.roleArn}
                      error={err("role")}
                      onChange={(roleArn) => set({ roleArn })}
                    />
                    <TextField
                      id="binding-region"
                      required
                      label="Region"
                      value={f.region}
                      error={err("region")}
                      onChange={(region) => set({ region })}
                    />
                  </div>
                )}
                {f.kind === "aws" && f.cloudRole && secret && (
                  <TestCloudRole
                    key={`${secret.id} ${f.roleArn} ${f.region}`}
                    s={secret}
                    roleArn={f.roleArn.trim()}
                    region={f.region.trim()}
                    ready={!errs.role && !errs.region}
                  />
                )}

                {f.kind === "gcp" && (
                  <>
                    <TextField
                      id="binding-provider"
                      required
                      label="Provider"
                      placeholder="projects/123/locations/global/workloadIdentityPools/locksmith/providers/gateway"
                      value={f.provider}
                      error={err("provider")}
                      onChange={(provider) => set({ provider })}
                    />
                    <TextField
                      id="binding-account"
                      label="Service account"
                      placeholder="agents@your-project.iam.gserviceaccount.com"
                      value={f.account}
                      error={err("account")}
                      onChange={(account) => set({ account })}
                    />
                  </>
                )}
                {f.kind === "gcp" && secret && (
                  <TestGcpAccess
                    key={`${secret.id} ${f.provider} ${f.account}`}
                    s={secret}
                    provider={providerName(f)}
                    account={f.account.trim()}
                    ready={!errs.provider && !errs.account}
                  />
                )}

                {f.kind === "mcp" && (
                  <Field>
                    <FieldLabel htmlFor="binding-decision">Tools without a rule</FieldLabel>
                    <Dropdown
                      id="binding-decision"
                      value={f.decision}
                      onChange={(v) => set({ decision: v as Fields["decision"] })}
                    >
                      <Option value="hide">Hidden</Option>
                      <Option value="allow">Allowed</Option>
                      <Option value="deny">Listed, calls refused</Option>
                      <Option value="hold">Need approval</Option>
                    </Dropdown>
                  </Field>
                )}
                {f.kind === "git" && (
                  <Field>
                    <FieldLabel id="binding-git-access">Agents can</FieldLabel>
                    <ToggleGroup
                      type="single"
                      value={f.push ? "push" : "fetch"}
                      onValueChange={(v) => v && set({ push: v === "push" })}
                      aria-labelledby="binding-git-access"
                      className="w-full"
                    >
                      <ToggleGroupItem value="fetch" className="flex-1">
                        Clone and fetch
                      </ToggleGroupItem>
                      <ToggleGroupItem value="push" className="flex-1">
                        Also push
                      </ToggleGroupItem>
                    </ToggleGroup>
                  </Field>
                )}
                {(f.kind === "aws" || f.kind === "gcp") && (
                  <Field orientation="horizontal">
                    <FieldContent>
                      <FieldLabel htmlFor="binding-vend">Hand credentials to the agent</FieldLabel>
                      <FieldDescription>
                        {f.kind === "aws"
                          ? "Off: Locksmith signs each call. On: the agent gets credentials that expire within the hour."
                          : "Off: Locksmith signs in each call. On: the agent can also get a token that expires within the hour."}
                      </FieldDescription>
                    </FieldContent>
                    <Switch
                      data-plain=""
                      id="binding-vend"
                      checked={f.vend}
                      onCheckedChange={(vend) => set({ vend })}
                    />
                  </Field>
                )}
              </>
            ),
          },
          ...(f.kind === "pg"
            ? [
                {
                  name: "Sign-in",
                  check: passes("login"),
                  body: (
                    <>
                      <DatabaseUser id="binding" f={f} set={set} err={err} />
                      <DatabaseOptions id="binding" f={f} set={set} />
                    </>
                  ),
                },
              ]
            : []),
          ...(authed
            ? [
                {
                  name: "Sign-in",
                  check: passes("header", "template", "username", "param", "tokenUrl", "client"),
                  body: (
                    <FieldSet>
                      <FieldLegend variant="label">How it signs in</FieldLegend>
                      <Cards
                        name="auth"
                        value={f.auth}
                        onChange={(auth) => setF((x) => withAuth(x, auth))}
                        options={AUTH.filter((a) => f.kind === "http" || HEADER_AUTH.includes(a.id)).map((a) => ({
                          id: a.id,
                          title: a.label,
                          about: a.about,
                          soon: !a.ready,
                        }))}
                      />
                      {f.auth === "header" && (
                        <TextField
                          id="binding-header"
                          required
                          label="Header name"
                          placeholder="X-API-Key"
                          value={f.header}
                          error={err("header")}
                          hint="Check the API's docs: often X-API-Key, Api-Key or PRIVATE-TOKEN."
                          onChange={(header) => set({ header })}
                        />
                      )}
                      {f.auth === "custom" && (
                        <div className="grid gap-4 sm:grid-cols-[10rem_1fr]">
                          <TextField
                            id="binding-header"
                            required
                            label="Header"
                            value={f.header}
                            error={err("header")}
                            onChange={(header) => set({ header })}
                          />
                          <TextField
                            id="binding-template"
                            required
                            label="Value"
                            value={f.template}
                            error={err("template")}
                            hint="{secret} is where the key goes."
                            onChange={(template) => set({ template })}
                          />
                        </div>
                      )}
                      {f.auth === "basic" && (
                        <PartField
                          id="binding-username"
                          label="Username"
                          from={f.userFrom}
                          froms={[
                            ["value", "Type it"],
                            ["secret", "From a secret"],
                            ["split", "In the key (user:password)"],
                          ]}
                          onFrom={(userFrom) => set({ userFrom })}
                          value={f.username}
                          onValue={(username) => set({ username })}
                          placeholder="bot@acme.com"
                          secretId={f.userSecretId}
                          onSecret={(userSecretId) => set({ userSecretId })}
                          secrets={valued}
                          error={err("username")}
                          hint={
                            f.userFrom === "split"
                              ? `${secret?.name ?? "The key"} holds user:password; Locksmith splits it at the first colon.`
                              : f.userFrom === "secret"
                                ? "Agents need a grant on this secret too."
                                : "Not a secret: shown here and in the binding."
                          }
                        />
                      )}
                      {f.auth === "query" && (
                        <TextField
                          id="binding-param"
                          required
                          label="Parameter name"
                          placeholder="api_key"
                          value={f.param}
                          error={err("param")}
                          hint="Check the API's docs: often api_key, key, token or access_token."
                          onChange={(param) => set({ param })}
                        />
                      )}
                      {f.auth === "oauth" && (
                        <>
                          <div className="grid gap-4 sm:grid-cols-[1fr_12rem]">
                            <TextField
                              id="binding-token-url"
                              required
                              label="Token URL"
                              placeholder="https://auth.example.com/oauth/token"
                              value={f.tokenUrl}
                              error={err("tokenUrl")}
                              hint={"Where Locksmith gets the token."}
                              onChange={(tokenUrl) => set({ tokenUrl })}
                            />
                            <TextField
                              id="binding-scope"
                              label="Scope"
                              placeholder="read write"
                              value={f.scope}
                              mono={false}
                              onChange={(scope) => set({ scope })}
                            />
                          </div>
                          <PartField
                            id="binding-client-id"
                            label="Client id"
                            from={f.clientFrom}
                            froms={[
                              ["value", "Type it"],
                              ["secret", "From a secret"],
                            ]}
                            onFrom={(clientFrom) => set({ clientFrom: clientFrom as Fields["clientFrom"] })}
                            value={f.clientId}
                            onValue={(clientId) => set({ clientId })}
                            placeholder="abc123"
                            secretId={f.clientSecretId}
                            onSecret={(clientSecretId) => set({ clientSecretId })}
                            secrets={valued}
                            error={err("client")}
                            hint={f.clientFrom === "secret" ? "Agents need a grant on this secret too." : undefined}
                          />
                        </>
                      )}
                    </FieldSet>
                  ),
                },
              ]
            : []),
          {
            name: "Review",
            check: passes("name"),
            body: (
              <>
                <TextField
                  id="binding-name"
                  required
                  label="Name"
                  value={f.name}
                  error={err("name")}
                  placeholder="stripe"
                  hint={
                    editing
                      ? "Shown in lists and the audit log."
                      : "Filled in for you. Shown in lists and the audit log."
                  }
                  onChange={(name) => {
                    setNamed(true);
                    set({ name });
                  }}
                />

                <Summary f={f} secret={secret?.name ?? "the secret"} nameOf={nameOf} />
              </>
            ),
          },
        ]}
      />
    </Modal>
  );
}

/** A secret as a chip: its name, and where it lives on hover and for screen readers. */
function SecretChip({ s, fallback }: { s: Secret | undefined; fallback: string }) {
  return (
    <Badge variant="outline" className="mono max-w-full whitespace-nowrap" title={s ? label(s) : fallback}>
      <KeyRound />
      {s ? s.name : fallback}
      {s && (
        <span className="min-w-0 overflow-hidden font-sans font-normal text-ellipsis opacity-75">
          {s.project}/{s.env}
        </span>
      )}
    </Badge>
  );
}

/**
 * The service's own mark when the console carries it, else the binding kind's icon. Only an install that turned favicons
 * on (`faviconUrl`) asks Google for the rest.
 */
function DomainIcon({ domain }: { domain: Domain }) {
  const [failed, setFailed] = useState(false);
  const id = domainMark(domain);
  const mark = id ? (CATALOG_LOGOS[id] ?? providerIcon(id)) : undefined;
  if (mark) return <BrandIcon svg={mark.svg} mono={mark.mono} size={16} className="shrink-0" />;
  const src = faviconUrl(domain, setting("VITE_FAVICONS") === "1");
  if (failed || !src)
    return <BindingIcon kind={domain.kinds[0] ?? "http"} className="size-4 shrink-0 text-muted-foreground" />;
  return (
    <img
      src={src}
      alt=""
      width={16}
      height={16}
      loading="lazy"
      referrerPolicy="no-referrer"
      className="size-4 shrink-0 rounded-sm"
      onError={() => setFailed(true)}
    />
  );
}

/** The domain's kinds as icons with names. */
function Kinds({ kinds }: { kinds: BindingKind[] }) {
  return (
    <span className="flex flex-wrap gap-x-2 text-xs text-muted-foreground">
      {kinds.map((k) => (
        <span key={k} className="inline-flex items-center gap-1">
          <BindingIcon kind={k} className="size-3" />
          {kindLabel(k)}
        </span>
      ))}
    </span>
  );
}

/** One domain: every secret it sends, with each one's sign-in, who set it and its actions. */
function DomainPanel({
  d,
  secretOf,
  usage,
  onAdd,
  onEdit,
  onRemove,
  onClose,
  canEdit,
}: {
  d: Domain;
  secretOf: (id: string) => Secret | undefined;
  usage: ReturnType<typeof domainUsage>;
  /** Only an owner or admin may change bindings; a member sees them read-only. */
  canEdit: boolean;
  onAdd: () => void;
  onEdit: (b: Binding) => void;
  onRemove: (b: Binding) => void;
  onClose: () => void;
}) {
  const n = d.bindings.length;
  return (
    <Sheet open onOpenChange={(o) => !o && onClose()}>
      <SheetContent className="data-[side=right]:w-full data-[side=right]:sm:max-w-lg">
        <SheetHeader icon={<BindingIcon kind={d.kinds[0] ?? "http"} />}>
          <SheetTitle className="mono truncate">{d.label}</SheetTitle>
          <SheetDescription>
            {n} {n === 1 ? "secret" : "secrets"}
            {usage ? ` · ${usage.week.toLocaleString("en-US")} calls in 7 days` : ""}
            {usage?.last ? ` · last ${ago(usage.last)}` : ""}
          </SheetDescription>
        </SheetHeader>
        <SheetBody className="grid grid-cols-[minmax(0,1fr)] content-start gap-3">
          <h3 className="text-sm font-medium">Secrets</h3>
          <ul className="grid gap-2" aria-label={`Secrets sent to ${d.label}`}>
            {d.bindings.map((b) => {
              const ids = secretsOf(b);
              const key = secretOf(ids[0] ?? "");
              const parts = ids.slice(1).map((id) => secretOf(id)?.name ?? "Unknown secret");
              return (
                <li key={b.id}>
                  <Item variant="outline" className="flex-nowrap items-start gap-3 px-3 py-2.5">
                    <span className="flex size-8 shrink-0 items-center justify-center rounded-md bg-muted text-muted-foreground">
                      <KeyRound className="size-4" />
                    </span>
                    <span className="grid min-w-0 flex-1 gap-1">
                      <span className="mono truncate text-sm font-medium">
                        {key?.name ?? "Unknown secret"}
                        {parts.length > 0 && <span className="text-muted-foreground"> + {parts.join(" + ")}</span>}
                      </span>
                      <span className="truncate text-xs text-muted-foreground">
                        {key ? `${key.project} · ${key.env}` : "—"} · {signInOf(b)}
                      </span>
                      <span className="flex flex-wrap items-center gap-1.5 text-xs text-muted-foreground">
                        <Badge variant={b.source === "first_use" ? "outline" : "secondary"}>
                          {sourceLabel(b.source)}
                        </Badge>
                        <span className="mono truncate text-xs">{b.name}</span>
                      </span>
                      {canEdit && b.kind === "pg" && <TestDatabase b={b} />}
                    </span>
                    {canEdit && (
                      <ItemActions>
                        <RowActions
                          name={b.name}
                          actions={[
                            { label: "Edit", run: () => onEdit(b) },
                            { label: "Remove from this domain", danger: true, run: () => onRemove(b) },
                          ]}
                        />
                      </ItemActions>
                    )}
                  </Item>
                </li>
              );
            })}
          </ul>
          {usage && usage.agents.length > 0 && (
            <>
              <h3 className="mt-3 text-sm font-medium">Used by in the last 7 days</h3>
              <p className="flex flex-wrap gap-1.5">
                {usage.agents.map((a) => (
                  <Badge key={a} variant="secondary" className="mono">
                    {a}
                  </Badge>
                ))}
              </p>
            </>
          )}
        </SheetBody>
        <SheetFooter className="flex-row border-t">
          {canEdit && (
            <Button type="button" onClick={onAdd}>
              <Icon name="plus" />
              Add a secret
            </Button>
          )}
          <Button variant="outline" type="button" onClick={onClose}>
            Close
          </Button>
        </SheetFooter>
      </SheetContent>
    </Sheet>
  );
}

type Open =
  | { panel: "new" }
  | { panel: "domain"; key: string }
  | { panel: "add"; key: string }
  | { panel: "edit"; id: string; key: string };

function Bindings({ say }: PageProps) {
  const canEdit = can("bindings.manage");
  const [list, setList] = useBindings();
  const [secs] = useSecrets();
  const [reqs] = useReqs();
  // Saving a secret and its first use make bindings on their own, so the list is read again each time the page opens.
  useEffect(() => {
    let on = true;
    send((r) => r.bindings()).then(
      (now) => on && now && setList(() => now),
      () => {}, // what is shown stays; the next visit tries again
    );
    return () => {
      on = false;
    };
  }, [setList]);
  // A binding of a secret this console has not met: an app or another user made it since the console opened.
  const unmet = list.some((b) => secretsOf(b).some((id) => !secs.some((s) => s.id === id)));
  useEffect(() => {
    if (unmet) learnNew().catch(() => {}); // it stays "Unknown secret" until the next look
  }, [unmet]);
  const [open, setOpen] = useState<Open | null>(null);
  const [confirming, setConfirming] = useState<string | null>(null);
  const secretOf = (id: string) => secs.find((x) => x.id === id);
  const secretName = (id: unknown) => {
    const s = secs.find((x) => x.id === id);
    return s ? label(s) : "Unknown secret";
  };
  const domains = domainsOf(list);
  const [q, setQ] = useState("");
  const [filters, setFilters] = useState<FilterValue>({});
  const shown = domains.filter((d) => domainMatches(d, q, filters, secretName));
  const usage = (d: Domain) => domainUsage(d, (id) => secretOf(id)?.name ?? "", reqs, NOW);
  const domain = open && open.panel !== "new" ? domains.find((d) => d.key === open.key) : undefined;
  const editing = open?.panel === "edit" ? list.find((b) => b.id === open.id) : undefined;
  const removing = confirming ? list.find((b) => b.id === confirming) : undefined;
  // Back to the domain after adding or editing one of its secrets; a domain left empty closes.
  const back = (key: string | undefined) => setOpen(key ? { panel: "domain", key } : null);

  const add = (f: Fields, key?: string) => {
    const spec = specOf(f);
    write(
      (r) => r.createBinding({ kind: f.kind, name: f.name, spec } as Parameters<typeof r.createBinding>[0]),
      (made) => {
        const b: Binding = made
          ? { id: made.id, kind: made.kind, name: made.name, spec: made.spec, source: "manual" }
          : { id: `local-${Date.now()}`, kind: f.kind, name: f.name, spec, source: "manual" };
        setList((l) => [...l, b]);
        back(key ?? domainOf(b).key);
        say(`Locksmith can now send ${secretName(spec["secret_id"])} to ${domainOf(b).label}`);
      },
      warn,
    );
  };
  const save = (old: Binding, f: Fields) => {
    const spec = specOf(f, old.spec);
    write(
      (r) => r.replaceBinding(old.id, { name: f.name, spec }),
      (made) => {
        const next: Binding = { ...old, name: made?.name ?? f.name, spec: made?.spec ?? spec, source: "manual" };
        setList((l) => l.map((b) => (b.id === old.id ? next : b)));
        back(domainOf(next).key);
        say(`Saved ${f.name}`);
      },
      warn,
    );
  };
  const remove = (b: Binding) =>
    write(
      (r) => r.deleteBinding(b.id),
      () => {
        const { key, label: where } = domainOf(b);
        const left = list.some((x) => x.id !== b.id && domainOf(x).key === key);
        setList((l) => l.filter((x) => x.id !== b.id));
        if (!left) setOpen(null);
        say(`${secretName(b.spec["secret_id"])} no longer goes to ${where}, within 10 seconds`);
      },
      warn,
    );

  return (
    <section>
      <Head title="Bindings">
        <Button variant="outline" asChild>
          <a href="#/access/activity/blocked">
            <Icon name="shield" />
            Blocked attempts
          </a>
        </Button>
        {canEdit && (
          <Button type="button" onClick={() => setOpen({ panel: "new" })} disabled={open?.panel === "new"}>
            <Icon name="plus" />
            Add a binding
          </Button>
        )}
      </Head>
      {/* Search and filters on their own row under the title, as on the gateway's other lists. */}
      {domains.length > 0 && (
        <FilterBar
          collapsed
          className="mb-4"
          defaultValue={filters}
          onChange={setFilters}
          filters={[
            { key: "type", label: "Type", options: [...new Set(domains.flatMap((d) => d.kinds.map(kindLabel)))] },
            { key: "source", label: "Source", options: [...new Set(domains.flatMap(domainSources))] },
          ]}
        >
          <InputGroup className="h-8 w-full sm:w-64">
            <InputGroupAddon>
              <Icon name="search" />
            </InputGroupAddon>
            <InputGroupInput
              type="search"
              aria-label="Search bindings"
              placeholder="Domain or secret"
              value={q}
              onChange={(e) => setQ(e.target.value)}
            />
          </InputGroup>
        </FilterBar>
      )}
      {!canEdit && (
        <p className="m-0 mb-4 text-[13px] text-muted-foreground">
          Only an owner or admin of this workspace can add, change or remove bindings.
        </p>
      )}
      <ConfirmDialog
        danger
        open={!!removing}
        onClose={() => setConfirming(null)}
        onConfirm={() => removing && remove(removing)}
        title={`Remove ${removing ? secretName(removing.spec["secret_id"]) : "this secret"}?`}
        confirmLabel="Remove"
      >
        Locksmith stops sending it to {removing ? domainOf(removing).label : "this domain"} within 10 seconds. The
        domain's other secrets stay.
      </ConfirmDialog>
      {open?.panel === "new" && (
        <BindingPanel
          start={blankFields()}
          editing={false}
          taken={list.map((b) => b.name)}
          onSave={(f) => add(f)}
          onClose={() => setOpen(null)}
        />
      )}
      {open?.panel === "domain" && domain && (
        <DomainPanel
          d={domain}
          secretOf={secretOf}
          usage={usage(domain)}
          canEdit={canEdit}
          onAdd={() => setOpen({ panel: "add", key: domain.key })}
          onEdit={(b) => setOpen({ panel: "edit", id: b.id, key: domain.key })}
          onRemove={(b) => setConfirming(b.id)}
          onClose={() => setOpen(null)}
        />
      )}
      {open?.panel === "add" && domain && (
        <BindingPanel
          start={{ ...blankFields(), ...domainFields(domain) }}
          editing={false}
          at={{ label: domain.label, fields: domainFields(domain) }}
          // The gateway takes one binding per secret in each kind, so a secret bound elsewhere is not offered.
          bound={list.filter((b) => b.kind === domainFields(domain).kind).map((b) => String(b.spec["secret_id"]))}
          taken={list.map((b) => b.name)}
          onSave={(f) => add(f, domain.key)}
          onClose={() => back(domain.key)}
        />
      )}
      {editing && (
        <BindingPanel
          key={editing.id}
          start={fieldsOf(editing)}
          editing
          taken={list.filter((b) => b.id !== editing.id).map((b) => b.name)}
          onSave={(f) => save(editing, f)}
          onClose={() => back(domain?.key)}
        />
      )}
      {domains.length === 0 ? (
        <Empty icon="http">
          <b>No bindings yet.</b> They appear as secrets are saved and used. Add one by hand for a Git host or AWS role,
          or to choose the address yourself. MCP servers have their own page, Smith MCP.
        </Empty>
      ) : shown.length === 0 ? (
        <Empty icon="search">No binding matches. Clear the filters or the search to see every domain.</Empty>
      ) : (
        <div className="table-wrap">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Domain</TableHead>
                <TableHead>Secrets</TableHead>
                <TableHead>Sign-in</TableHead>
                <TableHead>
                  <span className="whitespace-nowrap">Used by</span>
                </TableHead>
                <TableHead>
                  <span className="whitespace-nowrap">Last used</span>
                </TableHead>
                <TableHead className="num">
                  <span className="whitespace-nowrap">Calls (7d)</span>
                </TableHead>
                <TableHead>
                  <span className="sr-only">Actions</span>
                </TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {shown.map((d) => {
                const u = usage(d);
                const keys = [...new Set(d.bindings.flatMap(secretsOf))];
                const shown = keys.slice(0, 3);
                const more = keys.length - shown.length;
                const signIns = [...new Set(d.bindings.map(signInOf))];
                const agents = u?.agents ?? [];
                const openIt = () => setOpen({ panel: "domain", key: d.key });
                return (
                  <TableRow key={d.key} className="cursor-pointer" onClick={openIt}>
                    <TableCell>
                      <button
                        type="button"
                        className="grid grid-cols-[16px_auto] items-center gap-x-2.5 gap-y-0.5 text-left"
                        onClick={(e) => {
                          e.stopPropagation();
                          openIt();
                        }}
                      >
                        <DomainIcon domain={d} />
                        <span className="mono strong whitespace-nowrap">{d.label}</span>
                        <span className="col-start-2 flex flex-wrap items-center gap-1.5">
                          <Kinds kinds={d.kinds} />
                          {isInternalHost(d.label) && (
                            <Badge variant="secondary" title="A host on your own network">
                              Internal
                            </Badge>
                          )}
                          {[...new Set(d.bindings.map((b) => b.source ?? "manual"))].map((src) => (
                            <Badge
                              key={src}
                              variant={src === "first_use" ? "outline" : "secondary"}
                              className={src === "first_use" ? "text-(--warning-text)" : undefined}
                              title={
                                src === "first_use"
                                  ? "Bound to the host an agent called first. Check that it is the service you meant."
                                  : undefined
                              }
                            >
                              {sourceLabel(src)}
                            </Badge>
                          ))}
                        </span>
                      </button>
                    </TableCell>
                    <TableCell>
                      <span className="flex flex-wrap items-center gap-1.5">
                        {shown.map((id, i) => (
                          <SecretChip key={`${id}-${i}`} s={secretOf(id)} fallback="Unknown secret" />
                        ))}
                        {more > 0 && (
                          <Badge variant="secondary" aria-label={`${more} more`}>
                            +{more}
                          </Badge>
                        )}
                      </span>
                    </TableCell>
                    <TableCell className="text-muted-foreground small">
                      <span className="whitespace-nowrap">
                        {signIns.length === 1 ? signIns[0] : `${signIns.length} ways`}
                      </span>
                    </TableCell>
                    <TableCell className="text-muted-foreground small">
                      <span className="whitespace-nowrap" title={agents.join(", ") || undefined}>
                        {agents.length === 0
                          ? "—"
                          : agents.length === 1
                            ? agents[0]
                            : `${agents[0]} +${agents.length - 1}`}
                      </span>
                    </TableCell>
                    <TableCell className="text-muted-foreground">
                      <span className="whitespace-nowrap">
                        {!u ? "—" : u.last === null ? "Not used yet" : ago(u.last)}
                      </span>
                    </TableCell>
                    <TableCell className="num mono">{u ? u.week.toLocaleString("en-US") : "—"}</TableCell>
                    <TableCell className="num w-10" onClick={(e) => e.stopPropagation()}>
                      <RowActions
                        name={d.label}
                        actions={[
                          { label: "Open", run: openIt },
                          ...(canEdit
                            ? [{ label: "Add a secret", run: () => setOpen({ panel: "add", key: d.key }) }]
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
      )}
    </section>
  );
}

// Allowed hosts was a view of the same bindings by host; its old address opens Bindings.
export const pages: Pages = { "access/bindings": Bindings, "access/hosts": Bindings };
