// Adding and changing a binding.
import {
  AUTH,
  HEADER_AUTH,
  guessFor,
  kindLabel,
  nameFromHost,
  pairFor,
  problems,
  providerName,
  type BindingKind,
  type FieldName,
  type Fields,
  type Guess,
  uniqueName,
  withAuth,
} from "../bindings-data";
import { kindIconFor, type KindIconComponent } from "@locksmith-hq/ui/kind-icon";
import { Database, Server, ShieldCheck, Sparkles } from "lucide-react";
import { Item } from "@locksmith-hq/ui/item";
import { type Secret, useReqs, useSecrets } from "../gateway-data";
import {
  Field,
  FieldContent,
  FieldDescription,
  FieldError,
  FieldLabel,
  FieldLegend,
  FieldSet,
} from "@locksmith-hq/ui/field";
import { ToggleGroup, ToggleGroupItem } from "@locksmith-hq/ui/toggle-group";
import { Input } from "@locksmith-hq/ui/input";
import { Dropdown, Option } from "../../../Dropdown";
import { CodeBlock, CodeBlockContent, CodeBlockHeader, CodeBlockTitle } from "@locksmith-hq/ui/code-block";
import { useState } from "react";
import { Modal, ModalDescription, ModalTitle } from "../../Modal";
import { FormSteps } from "../../FormSteps";
import { SecretPicker } from "../secret-picker";
import { ChoiceCards } from "../../ChoiceCards";
import { InputGroup, InputGroupAddon, InputGroupInput, InputGroupText } from "@locksmith-hq/ui/input-group";
import { TextField } from "../../TextField";
import { KeyField, ServerFields } from "../../SshFields";
import { DatabaseAddress, DatabaseOptions, DatabaseUser } from "../../DatabaseFields";
import { TestCloudRole, TestGcpAccess } from "../../CloudRole";
import { Switch } from "@locksmith-hq/ui/switch";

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
export const BindingIcon = ({ kind, className }: { kind: BindingKind; className?: string }) => {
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
export function BindingPanel({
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
                    <ChoiceCards
                      id="kind"
                      label="kind"
                      className="grid-cols-2"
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
                      <ChoiceCards
                        id="auth"
                        label="auth"
                        className="grid-cols-2"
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
