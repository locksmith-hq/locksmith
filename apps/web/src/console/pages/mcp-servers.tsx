// Smith MCP > MCP servers: the remote MCP servers agents use through the gateway. The gateway signs in to each with one secret, so
// no agent ever holds the credential. A person reviews each tool's risk, and access rules say which agents may call
// which tools: allow, allow after a person approves the call, or deny. No rule means no access.
// Addresses: #/access/mcp-servers, and #/access/mcp-servers/<id>/<tab> for one server.
import { pickedDate } from "../time";
import { DocsLink } from "../docs";
import { Alert, AlertDescription, AlertTitle } from "@locksmith-hq/ui/alert";
import { Badge } from "@locksmith-hq/ui/badge";
import { Button } from "@locksmith-hq/ui/button";
import { Checkbox } from "@locksmith-hq/ui/checkbox";
import { ConfirmDialog } from "@locksmith-hq/ui/confirm-dialog";
import { DatePicker } from "@locksmith-hq/ui/date-picker";
import { Field, FieldDescription, FieldError, FieldLabel, FieldLegend, FieldSet } from "@locksmith-hq/ui/field";
import { Input } from "@locksmith-hq/ui/input";
import { InputGroup, InputGroupAddon, InputGroupInput, InputGroupText } from "@locksmith-hq/ui/input-group";
import { Item, ItemActions, ItemContent, ItemDescription, ItemTitle } from "@locksmith-hq/ui/item";
import { Loader } from "@locksmith-hq/ui/loader";
import { Pill } from "@locksmith-hq/ui/pill";
import { Spinner } from "@locksmith-hq/ui/spinner";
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
import { AvatarUpload } from "@locksmith-hq/ui/avatar-upload";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@locksmith-hq/ui/table";
import { PageTabs } from "@locksmith-hq/ui/page-tabs";
import { ToggleGroup, ToggleGroupItem } from "@locksmith-hq/ui/toggle-group";
import type {
  McpAccessCheck,
  McpCatalogEntry,
  McpProbe,
  McpRegistryServer,
  McpRule,
  McpServer,
  McpServerTool,
  McpToolRisk,
} from "@locksmith/control-plane-client";
import { ExternalLink } from "lucide-react";
import { useCallback, useEffect, useState, type FormEvent, type ReactNode } from "react";
import { Dropdown, Option } from "../../Dropdown";
import { apiIdOf, apiNameOf, isLive, send, type remote } from "../live";
import {
  Crumbs,
  Empty,
  Head,
  Icon,
  SectionHead,
  Switch,
  agents,
  ago,
  members,
  plural,
  projects,
  secrets,
  warn,
  type PageProps,
  type Pages,
} from "../kit";
import { paid } from "../paid";
import { GateBadge, Locked, useLocked } from "../plans";
import { sessions, viewer } from "../data";
import { useBindings } from "./bindings-data";
import { useSecrets, type Secret } from "./gateway-data";
import {
  EFFECTS,
  GRANT_MAX,
  GRANT_MAX_ABOUT,
  PLAN_FEATURE,
  RISKS,
  SAMPLE_CATALOG,
  SUBJECTS,
  blankRule,
  decisionLabel,
  effectLabel,
  expired,
  formFromCatalog,
  formFromProbe,
  formFromRegistry,
  formFromServer,
  formProblems,
  grantMaxLabel,
  hintsOf,
  localDay,
  newRuleBody,
  newServerBody,
  problemOf,
  reasonLabel,
  riskLabel,
  ruleLabel,
  ruleProblems,
  rulesBySubject,
  sampleCheck,
  sampleState,
  serverPatch,
  slugify,
  subjectInText,
  subjectLabel,
  toolNotices,
  toolsInReviewOrder,
  changedSinceReview,
  toolsLabel,
  type Effect,
  type RuleForm,
  type RuleRisk,
  type ServerForm,
  type SubjectKind,
  type ToolsKind,
} from "./mcp-servers-data";
import { sampleAgentAccess, sampleCallEvents, sampleMap, sampleRulesNaming } from "./mcp-access-data";
import { SecretPicker } from "./secret-picker";
import { ServerLogo } from "./mcp-logo";
import { McpDirectory } from "./mcp-directory";

const BASE = "#/access/mcp-servers";
const secs = (iso: string) => Math.floor(Date.parse(iso) / 1000);

const STATUS: Record<McpServer["status"], [label: string, tone: "live" | "warning" | "danger" | undefined]> = {
  active: ["Active", "live"],
  needs_sign_in: ["Needs sign-in", "warning"],
  failing: ["Failing", "danger"],
  paused: ["Paused", undefined],
  not_checked: ["Not checked", undefined],
};

/** The server's status, with when it was last checked and what went wrong on hover. */
function StatusPill({ server }: { server: McpServer }) {
  const [label, tone] = STATUS[server.status];
  const when = server.checked_at ? `Checked ${ago(secs(server.checked_at))}` : "Never checked";
  const title = server.check_problem ? `${when}: ${server.check_problem}` : when;
  return (
    <Pill tone={tone} title={title}>
      {label}
    </Pill>
  );
}

// ---------------------------------------------------------------------------------------------------------------
// Calls: the control plane when the console has one, else the sample rows below, changed in place.

type Api = Pick<
  typeof remote,
  | "listMcpCatalog"
  | "listMcpRegistry"
  | "listMcpServers"
  | "getMcpServer"
  | "createMcpServer"
  | "updateMcpServer"
  | "checkMcpServerConnection"
  | "probeMcpServer"
  | "setMcpServerIcon"
  | "deleteMcpServer"
  | "listMcpServerTools"
  | "reviewMcpTool"
  | "listMcpRules"
  | "createMcpRule"
  | "deleteMcpRule"
  | "checkMcpAccess"
  | "getAgentMcpAccess"
  | "getMcpAccessMap"
  | "listMcpRulesNaming"
  | "mcpCallEvents"
>;

let sample: ReturnType<typeof sampleState> | undefined;
const sampleRows = () => (sample ??= sampleState(secrets.find((s) => s.name === "GITHUB_DEPLOY_TOKEN")?.id ?? null));
const notFound = () => Promise.reject(new Error("That MCP server is gone."));
const now = () => new Date().toISOString();

const sampleApi: Api = {
  listMcpCatalog: async () => SAMPLE_CATALOG,
  listMcpRegistry: async () => [],
  listMcpServers: async () => [...sampleRows().servers],
  getMcpServer: async (id) => sampleRows().servers.find((s) => s.id === id) ?? notFound(),
  createMcpServer: async (body) => {
    const s: McpServer = {
      id: `srv-${body.slug}`,
      slug: body.slug,
      display_name: body.display_name,
      catalog_key: body.catalog_key ?? null,
      url: body.url ?? "",
      auth: body.credential.auth,
      secret_id: body.credential.secret_id ?? null,
      secret_version: body.credential.secret_version ?? (body.credential.auth === "none" ? null : 1),
      header: body.credential.header ?? null,
      template: body.credential.template ?? null,
      require_secret_grant: false,
      enabled: body.enabled ?? true,
      project_grant_max: body.project_grant_max ?? "read",
      steward_group_id: null,
      icon: body.icon ?? null,
      status: "active",
      checked_at: now(),
      check_problem: null,
      credential_hidden: false,
      created_by: viewer()?.email ?? null,
      created_at: now(),
      updated_at: now(),
    };
    const rows = sampleRows();
    rows.servers.push(s);
    rows.tools[s.id] = [];
    rows.rules[s.id] = [];
    return s;
  },
  updateMcpServer: async (id, p) => {
    const rows = sampleRows();
    const s = rows.servers.find((x) => x.id === id);
    if (!s) return notFound();
    const c = p.credential;
    Object.assign(s, {
      ...(p.display_name != null ? { display_name: p.display_name } : {}),
      ...(p.url != null ? { url: p.url } : {}),
      ...(p.enabled != null ? { enabled: p.enabled, status: p.enabled ? "active" : "paused" } : {}),
      ...(p.project_grant_max != null ? { project_grant_max: p.project_grant_max } : {}),
      ...(c
        ? {
            auth: c.auth,
            secret_id: c.secret_id ?? null,
            secret_version: c.auth === "none" ? null : (c.secret_version ?? 1),
            header: c.header ?? null,
            template: c.template ?? null,
          }
        : {}),
      updated_at: now(),
    });
    return { ...s };
  },
  checkMcpServerConnection: async (id) => {
    const s = sampleRows().servers.find((x) => x.id === id);
    if (!s) return notFound();
    Object.assign(s, { status: s.enabled ? "active" : "paused", checked_at: now(), check_problem: null });
    return { ...s };
  },
  probeMcpServer: async (url) => {
    const host = new URL(url).hostname.split(".").find((l) => !["mcp", "www", "api", "app"].includes(l)) ?? "server";
    const name = host.charAt(0).toUpperCase() + host.slice(1);
    return {
      url,
      sign_in: "key",
      tools: [],
      catalog_key: SAMPLE_CATALOG.find((e) => e.url.replace(/\/$/, "") === url.replace(/\/$/, ""))?.catalog_key ?? null,
      registry: null,
      display_name: name,
      slug: host,
    };
  },
  setMcpServerIcon: async (id, icon) => {
    const s = sampleRows().servers.find((x) => x.id === id);
    if (!s) return notFound();
    if (s.catalog_key) return Promise.reject(new Error("A catalog server's logo comes with the catalog."));
    Object.assign(s, { icon, updated_at: now() });
    return { ...s };
  },
  deleteMcpServer: async (id) => {
    const rows = sampleRows();
    rows.servers = rows.servers.filter((s) => s.id !== id);
  },
  listMcpServerTools: async (id) => [...(sampleRows().tools[id] ?? [])],
  reviewMcpTool: async (id, name, risk) => {
    const t = sampleRows().tools[id]?.find((x) => x.name === name);
    if (!t) return Promise.reject(new Error("No such tool."));
    Object.assign(t, { risk, reviewed_by: viewer()?.email ?? null, reviewed_at: now(), changed_at: null });
    return { ...t };
  },
  listMcpRules: async (id) => [...(sampleRows().rules[id] ?? [])],
  createMcpRule: async (id, body) => {
    if (body.subject_kind === "group")
      return Promise.reject(
        Object.assign(new Error("Rules for a group are part of the Team plan."), { problem: { type: PLAN_FEATURE } }),
      );
    const r: McpRule = {
      id: `rule-${Date.now()}`,
      server_id: id,
      subject_kind: body.subject_kind,
      subject_id: body.subject_id ?? null,
      tools: body.tools,
      risk_max: body.risk_max ?? null,
      tool_names: body.tool_names ?? [],
      effect: body.effect,
      expires_at: body.expires_at ?? null,
      reason: body.reason ?? null,
      created_by: viewer()?.email ?? null,
      created_at: now(),
    };
    (sampleRows().rules[id] ??= []).push(r);
    return r;
  },
  deleteMcpRule: async (id, ruleId) => {
    const rows = sampleRows();
    rows.rules[id] = (rows.rules[id] ?? []).filter((r) => r.id !== ruleId);
  },
  checkMcpAccess: async (id, agent) => {
    const rows = sampleRows();
    const s = rows.servers.find((x) => x.id === id);
    if (!s) return notFound();
    return sampleCheck(s, rows.tools[id] ?? [], rows.rules[id] ?? [], agent);
  },
  getAgentMcpAccess: async (agent) => sampleAgentAccess(sampleRows(), agent),
  getMcpAccessMap: async (scope) =>
    sampleMap(
      sampleRows(),
      scope?.projectId
        ? agents
            .filter((a) => sessions.some((s) => s.agent === a.name && s.project === scope.projectId))
            .map((a) => a.name)
        : agents.map((a) => a.name),
    ),
  listMcpRulesNaming: async (scope) =>
    sampleRulesNaming(sampleRows(), {
      projectId: scope.projectId,
      mine: [viewer()?.email ?? "", ...agents.map((a) => a.name)],
    }),
  mcpCallEvents: async () => ({ items: sampleCallEvents(), next: null }),
};

/** One call: the API's answer, or the sample's. Rejects with the message to show, the problem type kept on it. */
export function call<T>(f: (r: Api) => Promise<T>): Promise<T> {
  return isLive() ? (send(f) as Promise<T>) : f(sampleApi);
}

// ---------------------------------------------------------------------------------------------------------------
// Who the viewer is, and names for the ids the API answers with.

/** Owners and admins change servers and tools; anyone may add the narrower rules the API lets them. */
export const viewerIsAdmin = () => viewer()?.role === "Owner" || viewer()?.role === "Admin";

const subjectApiKind = (k: SubjectKind) =>
  k === "user" ? "member" : k === "agent" ? "agent" : k === "group" ? "group" : "project";
/** A member's name for their email, when the members list gives one. */
const memberName = (email: string) => members.find((m) => m.email === email)?.name || email;
/**
 * What the console shows for a subject's id: an agent's name, a person's name (their email when they have none),
 * a group's or a project's name. An id the console does not know stays as it is.
 */
export const subjectName = (kind: SubjectKind, id: string) => {
  const key = apiNameOf(subjectApiKind(kind), id);
  if (!key) return id;
  return kind === "user" ? memberName(key) : key;
};
/** The API's id for what the form picked (on sample data, the name itself). */
const subjectId = (kind: SubjectKind, key: string) =>
  kind === "group" ? key : (apiIdOf(subjectApiKind(kind), key) ?? key);
/** A person's name (or email) for a user id the API answers with. */
const personName = (id: string | null) => (id ? subjectName("user", id) : "someone");

/** Secrets the gateway may sign in with: not bound already, and not used by another server. */
function useCredentialSecrets(servers: readonly McpServer[], except?: string) {
  const [secs] = useSecrets();
  const [bindings] = useBindings();
  const used = new Set<string>([
    ...bindings.map((b) => String(b.spec["secret_id"] ?? "")),
    ...servers.filter((s) => s.id !== except && s.secret_id).map((s) => s.secret_id!),
  ]);
  return { all: secs, offered: secs.filter((s) => !used.has(s.id)) };
}

// ---------------------------------------------------------------------------------------------------------------
// Small parts

export function Problem({ message }: { message: string }) {
  return message ? (
    <Alert variant="destructive" className="mb-4">
      <AlertDescription>{message}</AlertDescription>
    </Alert>
  ) : null;
}

function RiskBadge({ risk }: { risk: McpToolRisk }) {
  return risk === "unreviewed" ? (
    <Pill tone="warning">Not reviewed</Pill>
  ) : (
    <Badge variant={risk === "destructive" ? "destructive" : risk === "write" ? "secondary" : "outline"}>
      {riskLabel(risk)}
    </Badge>
  );
}

function EffectBadge({ effect }: { effect: Effect }) {
  return (
    <Badge variant={effect === "deny" ? "destructive" : effect === "approve" ? "secondary" : "default"}>
      {effectLabel(effect)}
    </Badge>
  );
}

function TextField({
  id,
  label,
  value,
  onChange,
  error,
  hint,
  placeholder,
  mono = true,
}: {
  id: string;
  label: string;
  value: string;
  onChange: (v: string) => void;
  error?: string;
  hint?: ReactNode;
  placeholder?: string;
  mono?: boolean;
}) {
  return (
    <Field data-invalid={!!error || undefined}>
      <FieldLabel htmlFor={id}>{label}</FieldLabel>
      <Input
        id={id}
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

/** How the gateway signs in: a secret in a header, or nothing. A catalog server's shape is fixed. */
function CredentialFields({
  f,
  set,
  errs,
  secrets,
  offered,
  hint,
  fixedAuth,
}: {
  f: ServerForm;
  set: (p: Partial<ServerForm>) => void;
  errs: ReturnType<typeof formProblems>;
  secrets: readonly Secret[];
  offered: readonly Secret[];
  hint?: string;
  fixedAuth: boolean;
}) {
  const chosen = secrets.find((s) => s.id === f.secretId);
  return (
    <FieldSet>
      <FieldLegend variant="label">How the gateway signs in</FieldLegend>
      {!fixedAuth && (
        <ToggleGroup
          type="single"
          variant="outline"
          size="sm"
          value={f.auth}
          onValueChange={(v) => v && set({ auth: v as ServerForm["auth"] })}
          aria-label="Sign-in"
        >
          <ToggleGroupItem value="secret_header">A secret in a header</ToggleGroupItem>
          <ToggleGroupItem value="none">No sign-in</ToggleGroupItem>
        </ToggleGroup>
      )}
      {f.auth === "secret_header" ? (
        <>
          <Field data-invalid={!!errs.secret || undefined}>
            <FieldLabel id="mcp-secret">Secret</FieldLabel>
            <SecretPicker
              chosen={chosen}
              offered={offered}
              onPick={(s) => set({ secretId: s.id, secretVersion: s.version || null })}
              onClear={() => set({ secretId: "", secretVersion: null })}
            />
            {errs.secret ? (
              <FieldError>{errs.secret}</FieldError>
            ) : (
              <FieldDescription>
                {hint ? `${hint}. ` : ""}The gateway sends it; agents never see it. A secret used by a binding or
                another server is not offered.
              </FieldDescription>
            )}
          </Field>
          <div className="grid gap-4 sm:grid-cols-[10rem_1fr]">
            <TextField
              id="mcp-header"
              label="Header"
              value={f.header}
              error={errs.header}
              onChange={(header) => set({ header })}
            />
            <TextField
              id="mcp-template"
              label="Value"
              value={f.template}
              error={errs.template}
              hint="{secret} is where the key goes."
              onChange={(template) => set({ template })}
            />
          </div>
        </>
      ) : (
        <FieldDescription>The gateway calls the server without a credential.</FieldDescription>
      )}
    </FieldSet>
  );
}

function GrantMaxField({
  value,
  onChange,
}: {
  value: ServerForm["grantMax"];
  onChange: (v: ServerForm["grantMax"]) => void;
}) {
  return (
    <Field>
      <FieldLabel htmlFor="mcp-grant-max">Project admins may allow</FieldLabel>
      <Dropdown id="mcp-grant-max" value={value} onChange={(v) => onChange(v as ServerForm["grantMax"])}>
        {GRANT_MAX.map((g) => (
          <Option key={g.id} value={g.id}>
            {g.label}
          </Option>
        ))}
      </Dropdown>
      <FieldDescription>{GRANT_MAX_ABOUT}</FieldDescription>
    </Field>
  );
}

// ---------------------------------------------------------------------------------------------------------------
// Connect

/** An API detail as a sentence: capital first letter, full stop. */
function sentence(text: string): string {
  const t = text.trim();
  if (!t) return t;
  const s = t.charAt(0).toUpperCase() + t.slice(1);
  return /[.!?]$/.test(s) ? s : `${s}.`;
}

/** Connect a catalog server (`entry`) or a custom one (`entry` null). The API saves it only after the gateway
 * signed in and listed its tools. */
/** What trying the address found, above the form it filled in. */
function ProbeFound({ probe }: { probe: McpProbe }) {
  const names = probe.tools.map((t) => t.title || t.name);
  return (
    <Alert>
      <AlertDescription>
        {probe.sign_in === "none"
          ? `It answered with no sign-in and offers ${names.length} ${names.length === 1 ? "tool" : "tools"}${
              names.length ? `: ${names.slice(0, 6).join(", ")}${names.length > 6 ? ", and more" : ""}` : ""
            }.`
          : `It asks for a key. Pick the secret that holds it${
              probe.registry?.header_hint ? ` (the MCP Registry says: ${probe.registry.header_hint})` : ""
            }.`}
      </AlertDescription>
    </Alert>
  );
}

function ConnectSheet({
  entry,
  registry,
  probed,
  servers,
  onDone,
  onClose,
}: {
  entry: McpCatalogEntry | null;
  /** A server from the MCP Registry: a custom server, filled in from it. */
  registry?: McpRegistryServer;
  /** An address the gateway tried: a custom server, filled in with what it found. */
  probed?: McpProbe;
  servers: readonly McpServer[];
  onDone: (s: McpServer) => void;
  onClose: () => void;
}) {
  const [f, setF] = useState(() =>
    probed
      ? formFromProbe(
          probed,
          servers.map((s) => s.slug),
        )
      : registry
        ? formFromRegistry(
            registry,
            servers.map((s) => s.slug),
          )
        : formFromCatalog(
            entry,
            servers.map((s) => s.slug),
          ),
  );
  const [tried, setTried] = useState(false);
  const [slugEdited, setSlugEdited] = useState(false);
  const [busy, setBusy] = useState(false);
  const [failed, setFailed] = useState("");
  const { all, offered } = useCredentialSecrets(servers);
  const set = (p: Partial<ServerForm>) => setF((x) => ({ ...x, ...p }));
  const errs = tried ? formProblems(f) : {};
  const title = entry
    ? `Connect ${entry.display_name}`
    : probed
      ? `Connect ${probed.display_name}`
      : registry
        ? `Connect ${registry.title}`
        : "Add a custom server";
  const submit = (e: FormEvent) => {
    e.preventDefault();
    setTried(true);
    if (Object.keys(formProblems(f)).length) return;
    setBusy(true);
    setFailed("");
    call((r) => r.createMcpServer(newServerBody(f))).then(
      (s) => {
        setBusy(false);
        onDone(s);
      },
      (err: Error) => {
        setBusy(false);
        setFailed(err.message);
      },
    );
  };
  return (
    <Sheet open onOpenChange={(o) => !o && onClose()}>
      <SheetContent className="data-[side=right]:w-full data-[side=right]:sm:max-w-lg">
        <form className="flex h-full min-h-0 flex-col" onSubmit={submit} aria-label={title} noValidate>
          <SheetHeader>
            <SheetTitle className="flex items-center gap-2">
              {entry && <ServerLogo catalogKey={entry.catalog_key} name={entry.display_name} size={24} />}
              {title}
            </SheetTitle>
            <SheetDescription>
              The gateway signs in and lists the server's tools first; it is saved only if that works. Agents reach it
              through the gateway, and nobody can use it until you add a rule.
            </SheetDescription>
            <DocsLink topic="mcp" />
          </SheetHeader>
          <SheetBody className="grid grid-cols-[minmax(0,1fr)] content-start gap-6">
            {probed && <ProbeFound probe={probed} />}
            {!entry && (
              <Field>
                <FieldLabel>Logo</FieldLabel>
                <AvatarUpload
                  name={f.displayName.trim()}
                  src={f.icon}
                  shape="square"
                  hint="Optional. Your company's or the tool's logo, shown beside the server's name."
                  onChange={(icon) => set({ icon })}
                  onRemove={() => set({ icon: null })}
                />
              </Field>
            )}
            <TextField
              id="mcp-name"
              label="Name"
              mono={false}
              value={f.displayName}
              error={errs.displayName}
              onChange={(displayName) =>
                // A custom server's gateway address follows its name until someone edits the address itself
                // (self-host trial 8). A catalog server's address comes from the catalog.
                set(
                  entry || slugEdited
                    ? { displayName }
                    : {
                        displayName,
                        slug: slugify(
                          displayName,
                          servers.map((x) => x.slug),
                        ),
                      },
                )
              }
            />
            {entry ? (
              <Field>
                <FieldLabel>Address</FieldLabel>
                <p className="mono text-sm">{entry.url}</p>
                <FieldDescription>
                  <a href={entry.docs_url} target="_blank" rel="noreferrer" className="inline-flex items-center gap-1">
                    {entry.display_name} documentation <ExternalLink className="size-3" aria-hidden />
                  </a>
                </FieldDescription>
              </Field>
            ) : (
              <TextField
                id="mcp-url"
                label="Address"
                placeholder="https://mcp.example.com/mcp"
                value={f.url}
                error={errs.url}
                hint="The server's https address."
                onChange={(url) => set({ url })}
              />
            )}
            <Field data-invalid={!!errs.slug || undefined}>
              <FieldLabel htmlFor="mcp-slug">Address on the gateway</FieldLabel>
              <InputGroup>
                <InputGroupAddon>
                  <InputGroupText>/mcp/upstream/</InputGroupText>
                </InputGroupAddon>
                <InputGroupInput
                  id="mcp-slug"
                  className="mono"
                  value={f.slug}
                  spellCheck={false}
                  autoComplete="off"
                  aria-invalid={!!errs.slug || undefined}
                  onChange={(e) => {
                    setSlugEdited(true);
                    set({ slug: e.target.value });
                  }}
                />
              </InputGroup>
              {errs.slug ? (
                <FieldError>{errs.slug}</FieldError>
              ) : (
                <FieldDescription>Where agents find it. It cannot change later.</FieldDescription>
              )}
            </Field>
            <CredentialFields
              f={f}
              set={set}
              errs={errs}
              secrets={all}
              offered={offered}
              hint={entry?.credential_hint}
              fixedAuth={!!entry}
            />
            <GrantMaxField value={f.grantMax} onChange={(grantMax) => set({ grantMax })} />
            {failed && (
              <Alert variant="destructive">
                <AlertTitle>Couldn't connect</AlertTitle>
                <AlertDescription>{sentence(failed)}</AlertDescription>
              </Alert>
            )}
          </SheetBody>
          <SheetFooter className="flex-row border-t">
            <Button type="submit" disabled={busy}>
              {busy ? <Spinner /> : null}
              {busy ? "Checking…" : entry ? "Connect" : "Add server"}
            </Button>
            <Button variant="outline" type="button" onClick={onClose}>
              Cancel
            </Button>
          </SheetFooter>
        </form>
      </SheetContent>
    </Sheet>
  );
}

// ---------------------------------------------------------------------------------------------------------------
// The list

function ServerList({ say }: { say: (note: string) => void }) {
  const admin = viewerIsAdmin();
  const [catalog, setCatalog] = useState<McpCatalogEntry[]>([]);
  const [servers, setServers] = useState<McpServer[]>([]);
  const [toolCount, setToolCount] = useState<Record<string, number>>({});
  const [loaded, setLoaded] = useState(false);
  const [failed, setFailed] = useState("");
  const [connecting, setConnecting] = useState<McpCatalogEntry | null | undefined>(undefined);
  const [browsing, setBrowsing] = useState(false);
  const [fromRegistry, setFromRegistry] = useState<McpRegistryServer | null>(null);
  const [probed, setProbed] = useState<McpProbe | null>(null);
  const searchRegistry = useCallback((q: string) => call((r) => r.listMcpRegistry(q)), []);
  const probe = useCallback((url: string) => call((r) => r.probeMcpServer(url)), []);
  const [secs] = useSecrets();

  useEffect(() => {
    Promise.all([call((r) => r.listMcpCatalog()).catch(() => []), call((r) => r.listMcpServers())]).then(
      ([c, s]) => {
        setCatalog(c);
        setServers(s);
        setLoaded(true);
        // Tool counts are a nicety: one read per server, and a failed one shows a dash.
        for (const x of s)
          call((r) => r.listMcpServerTools(x.id)).then(
            (t) => setToolCount((m) => ({ ...m, [x.id]: t.length })),
            () => undefined,
          );
      },
      (e: Error) => {
        setFailed(e.message);
        setLoaded(true);
      },
    );
  }, []);

  const toggle = (s: McpServer, enabled: boolean) =>
    call((r) => r.updateMcpServer(s.id, { enabled })).then(
      (next) => {
        setServers((l) => l.map((x) => (x.id === s.id ? next : x)));
        say(enabled ? `${s.display_name} is on` : `${s.display_name} is off: agents lose its tools at once`);
      },
      (e: Error) => warn(e.message),
    );

  const secretName = (id: string | null) =>
    id ? (secs.find((x) => x.id === id)?.name ?? "A secret you cannot see") : "";

  return (
    <section>
      <Head
        title="MCP servers"
        sub="Remote MCP servers your agents use through the gateway. The gateway signs in with the server's secret, so agents never hold it. No rule means no access."
      >
        {admin && (
          <Button type="button" onClick={() => setBrowsing(true)}>
            <Icon name="plus" />
            Add server
          </Button>
        )}
      </Head>
      <Problem message={failed} />
      {browsing && (
        <McpDirectory
          catalog={catalog}
          servers={servers}
          onClose={() => setBrowsing(false)}
          onCustom={() => {
            setBrowsing(false);
            setConnecting(null);
          }}
          onConnect={(e) => {
            setBrowsing(false);
            setConnecting(e);
          }}
          searchRegistry={searchRegistry}
          onConnectRegistry={(e) => {
            setBrowsing(false);
            setFromRegistry(e);
            setConnecting(null);
          }}
          probe={probe}
          onConnectProbed={(p) => {
            setBrowsing(false);
            setProbed(p);
            setConnecting(null);
          }}
        />
      )}
      {connecting !== undefined && (
        <ConnectSheet
          entry={connecting}
          registry={fromRegistry ?? undefined}
          probed={probed ?? undefined}
          servers={servers}
          onClose={() => {
            setConnecting(undefined);
            setFromRegistry(null);
            setProbed(null);
          }}
          onDone={(s) => {
            setConnecting(undefined);
            setFromRegistry(null);
            setProbed(null);
            setServers((l) => [...l, s]);
            say(`Connected ${s.display_name}. Add a rule so agents can use it.`);
            location.hash = `${BASE}/${s.id}/rules`;
          }}
        />
      )}
      <SectionHead>
        <h2>Connected</h2>
        {servers.length > 0 && <span className="n">{servers.length}</span>}
      </SectionHead>
      {!loaded ? (
        <Loader />
      ) : servers.length === 0 ? (
        <Empty icon="s_terminal">
          No MCP servers yet. {admin ? "Add one from Smith MCP, or by its address." : "Owners and admins add them."}
        </Empty>
      ) : (
        <div className="table-wrap">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Server</TableHead>
                <TableHead>Status</TableHead>
                <TableHead>Sign-in</TableHead>
                <TableHead className="num">Tools</TableHead>
                <TableHead>On</TableHead>
                <TableHead>
                  <span className="sr-only">Actions</span>
                </TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {servers.map((s) => (
                <TableRow key={s.id}>
                  <TableCell>
                    <a href={`${BASE}/${s.id}`} className="grid min-w-0 gap-0.5">
                      <span className="strong flex items-center gap-2">
                        <ServerLogo catalogKey={s.catalog_key} icon={s.icon} name={s.display_name} />
                        {s.display_name}
                      </span>
                      <span className="mono truncate text-xs text-muted-foreground">
                        /mcp/upstream/{s.slug} · {s.url}
                      </span>
                    </a>
                  </TableCell>
                  <TableCell>
                    <StatusPill server={s} />
                  </TableCell>
                  <TableCell className="small text-muted-foreground">
                    {s.auth === "none" ? (
                      "None"
                    ) : s.credential_hidden ? (
                      "Set by an admin"
                    ) : s.secret_id ? (
                      <span className="mono">{secretName(s.secret_id)}</span>
                    ) : (
                      <Pill tone="danger">Secret deleted</Pill>
                    )}
                  </TableCell>
                  <TableCell className="num mono">{toolCount[s.id] ?? "—"}</TableCell>
                  <TableCell>
                    <Switch
                      label={`${s.display_name} on`}
                      checked={s.enabled}
                      disabled={!admin}
                      onChange={(on) => void toggle(s, on)}
                    />
                  </TableCell>
                  <TableCell className="num w-10">
                    <RowActions
                      name={s.display_name}
                      actions={[
                        { label: "Tools", run: () => (location.hash = `${BASE}/${s.id}/tools`) },
                        { label: "Access rules", run: () => (location.hash = `${BASE}/${s.id}/rules`) },
                        { label: "Check access", run: () => (location.hash = `${BASE}/${s.id}/check`) },
                        ...(admin
                          ? [{ label: "Settings", run: () => (location.hash = `${BASE}/${s.id}/settings`) }]
                          : []),
                      ]}
                    />
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </div>
      )}
    </section>
  );
}

// ---------------------------------------------------------------------------------------------------------------
// One server

const TABS = [
  ["tools", "Tools"],
  ["rules", "Access rules"],
  ["check", "Check access"],
  ["settings", "Settings"],
] as const;
type Tab = (typeof TABS)[number][0];

function ToolsTab({
  server,
  tools,
  setTools,
  say,
}: {
  server: McpServer;
  tools: McpServerTool[];
  setTools: (f: (t: McpServerTool[]) => McpServerTool[]) => void;
  say: (note: string) => void;
}) {
  const admin = viewerIsAdmin();
  const notices = toolNotices(tools, admin);
  const review = (t: McpServerTool, risk: McpToolRisk) =>
    call((r) => r.reviewMcpTool(server.id, t.name, risk)).then(
      (next) => {
        setTools((l) => l.map((x) => (x.name === t.name ? next : x)));
        say(`${t.name} is now ${riskLabel(risk).toLowerCase()}`);
      },
      (e: Error) => warn(e.message),
    );
  return (
    <>
      <Head
        title="Tools"
        sub="The tools the gateway saw when an agent listed them. Give each one a risk: a rule that goes by risk covers only reviewed tools. What the server says about a tool is a hint, not a review."
      />
      {notices.map((n) => (
        <Alert key={n} className="mb-4">
          <AlertDescription>{n}</AlertDescription>
        </Alert>
      ))}
      {tools.length === 0 ? (
        <Empty icon="s_terminal">
          No tools seen yet. They appear the first time an agent lists this server's tools through the gateway.
        </Empty>
      ) : (
        <div className="table-wrap">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Tool</TableHead>
                <TableHead>Server's hints</TableHead>
                <TableHead>Risk</TableHead>
                <TableHead>Reviewed</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {toolsInReviewOrder(tools).map((t) => (
                <TableRow
                  key={t.name}
                  data-unreviewed={t.risk === "unreviewed" || undefined}
                  className={t.risk === "unreviewed" ? "bg-muted/50" : undefined}
                >
                  <TableCell>
                    <span className="grid gap-0.5">
                      <span className="mono strong">{t.name}</span>
                      {t.title && <span className="text-xs text-muted-foreground">{t.title}</span>}
                      {/* The server's own words about the tool: shown as plain text, never as markup. */}
                      {changedSinceReview(t) ? (
                        <>
                          <span>
                            <Pill tone="warning" title={`Changed ${ago(secs(t.changed_at!))}`}>
                              Changed, calls held
                            </Pill>
                          </span>
                          <DescriptionChange before={t.previous_description} now={t.description} />
                        </>
                      ) : (
                        t.description && (
                          <span className="max-w-prose text-xs text-muted-foreground wrap-anywhere">
                            {t.description}
                          </span>
                        )
                      )}
                    </span>
                  </TableCell>
                  <TableCell>
                    <span className="flex flex-wrap gap-1">
                      {hintsOf(t).map((h) => (
                        <Badge key={h} variant="outline" className="font-normal">
                          {h}
                        </Badge>
                      ))}
                      {hintsOf(t).length === 0 && <span className="text-muted-foreground">—</span>}
                    </span>
                  </TableCell>
                  <TableCell>
                    {admin ? (
                      <Dropdown
                        aria-label={`Risk of ${t.name}`}
                        value={t.risk}
                        onChange={(v) => void review(t, v as McpToolRisk)}
                      >
                        {RISKS.map((r) => (
                          <Option key={r.id} value={r.id}>
                            {r.label}
                          </Option>
                        ))}
                      </Dropdown>
                    ) : (
                      <RiskBadge risk={t.risk} />
                    )}
                  </TableCell>
                  <TableCell className="small text-muted-foreground">
                    {t.reviewed_at ? `${personName(t.reviewed_by)}, ${ago(secs(t.reviewed_at))}` : "—"}
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </div>
      )}
    </>
  );
}

/** A changed tool's old description next to its new one, so a review sees what changed. Plain text only. */
function DescriptionChange({ before, now }: { before: string | null; now: string | null }) {
  // An unknown old text (recorded before the console kept it) is not an empty one.
  const line = (label: string, text: string | null, none: string) => (
    <span className="grid gap-0.5">
      <span className="text-[11px] font-medium uppercase tracking-wide text-muted-foreground">{label}</span>
      <span className="max-w-prose text-xs wrap-anywhere">
        {text ?? <span className="text-muted-foreground">{none}</span>}
      </span>
    </span>
  );
  return (
    <span
      className="mt-1 grid max-w-prose gap-2 rounded-md border border-border bg-background p-2"
      data-slot="description-change"
    >
      {line("Before", before, "Not recorded")}
      {line("Now", now, "No description")}
    </span>
  );
}

/** The rule sheet's form; a plain box when the group form inside it submits itself, since a form may not hold another. */
function SheetForm({
  plain,
  className,
  onSubmit,
  label,
  children,
}: {
  plain: boolean;
  className: string;
  onSubmit: (e: FormEvent) => void;
  label: string;
  children: ReactNode;
}) {
  return plain ? (
    <div className={className} role="group" aria-label={label}>
      {children}
    </div>
  ) : (
    <form className={className} onSubmit={onSubmit} aria-label={label} noValidate>
      {children}
    </form>
  );
}

/** The add-rule panel. Non-admins see the rules they may add: for a project, or narrowing an agent. */
function RuleSheet({
  server,
  tools,
  onDone,
  onClose,
}: {
  server: McpServer;
  tools: McpServerTool[];
  onDone: (r: McpRule) => void;
  onClose: () => void;
}) {
  const admin = viewerIsAdmin();
  const groupsLocked = useLocked("groups");
  const [f, setF] = useState<RuleForm>(() => ({ ...blankRule(), ...(admin ? {} : { effect: "deny" as Effect }) }));
  const [tried, setTried] = useState(false);
  const [busy, setBusy] = useState(false);
  const [failed, setFailed] = useState("");
  const [planLocked, setPlanLocked] = useState(false);
  const set = (p: Partial<RuleForm>) => setF((x) => ({ ...x, ...p }));
  const errs = tried ? ruleProblems(f) : {};
  const kinds = admin ? SUBJECTS : SUBJECTS.filter((s) => s.id === "agent" || s.id === "project");
  // A member narrows their own agent (deny or approve); a project admin's project rules stop at the server's ceiling.
  const effects = !admin && f.subjectKind === "agent" ? EFFECTS.filter((e) => e.id !== "allow") : EFFECTS;
  const groupBlocked = f.subjectKind === "group" && (groupsLocked || planLocked);
  // A build with group rules (see ../paid.ts) brings its own form for a group subject; without it the group is locked.
  const GroupRule = paid.pages["mcp/group-rule"];
  const groupForm = f.subjectKind === "group" && !groupBlocked && !!GroupRule;
  const tomorrow = localDay(new Date(Date.now() + 86400_000));

  const pickKind = (subjectKind: SubjectKind) => {
    setPlanLocked(false);
    set({
      subjectKind,
      subjectId: "",
      ...(!admin && subjectKind === "agent" && f.effect === "allow" ? { effect: "deny" as Effect } : {}),
    });
  };
  const submit = (e: FormEvent) => {
    e.preventDefault();
    setTried(true);
    if (Object.keys(ruleProblems(f)).length || groupBlocked) return;
    setBusy(true);
    setFailed("");
    call((r) => r.createMcpRule(server.id, newRuleBody(f, subjectId))).then(
      (rule) => {
        setBusy(false);
        onDone(rule);
      },
      (err: Error) => {
        setBusy(false);
        if (problemOf(err) === PLAN_FEATURE) setPlanLocked(true);
        else setFailed(err.message);
      },
    );
  };

  return (
    <Sheet open onOpenChange={(o) => !o && onClose()}>
      <SheetContent className="data-[side=right]:w-full data-[side=right]:sm:max-w-lg">
        <SheetForm plain={groupForm} className="flex h-full min-h-0 flex-col" onSubmit={submit} label="Add a rule">
          <SheetHeader>
            <SheetTitle>Add a rule</SheetTitle>
            <SheetDescription>
              Say who may call which of {server.display_name}'s tools. A deny wins over everything; otherwise the most
              specific rule decides.
            </SheetDescription>
            <DocsLink topic="mcp" />
          </SheetHeader>
          <SheetBody className="grid grid-cols-[minmax(0,1fr)] content-start gap-6">
            <Field data-invalid={!!errs.subject || undefined}>
              <FieldLabel htmlFor="rule-subject-kind">For</FieldLabel>
              <Dropdown id="rule-subject-kind" value={f.subjectKind} onChange={(v) => pickKind(v as SubjectKind)}>
                {kinds.map((k) => (
                  <Option key={k.id} value={k.id}>
                    {k.label}
                    {k.id === "group" && <GateBadge feature="groups" />}
                  </Option>
                ))}
              </Dropdown>
              {f.subjectKind === "agent" && (
                <Dropdown
                  aria-label="Agent"
                  value={f.subjectId || undefined}
                  onChange={(subjectId) => set({ subjectId })}
                >
                  {agents.map((a) => (
                    <Option key={a.name} value={a.name}>
                      {a.name}
                    </Option>
                  ))}
                </Dropdown>
              )}
              {f.subjectKind === "user" && (
                <Dropdown
                  aria-label="User"
                  value={f.subjectId || undefined}
                  onChange={(subjectId) => set({ subjectId })}
                >
                  {members
                    .filter((m) => m.email)
                    .map((m) => (
                      <Option key={m.email} value={m.email}>
                        {m.name} ({m.email})
                      </Option>
                    ))}
                </Dropdown>
              )}
              {f.subjectKind === "project" && (
                <Dropdown
                  aria-label="Project"
                  value={f.subjectId || undefined}
                  onChange={(subjectId) => set({ subjectId })}
                >
                  {projects.map((p) => (
                    <Option key={p.id} value={p.id}>
                      {p.id}
                    </Option>
                  ))}
                </Dropdown>
              )}
              {f.subjectKind === "group" && !groupBlocked && !groupForm && (
                <Input
                  aria-label="Group id"
                  className="mono"
                  value={f.subjectId}
                  placeholder="Group id"
                  onChange={(e) => set({ subjectId: e.target.value })}
                />
              )}
              {errs.subject ? (
                <FieldError>{errs.subject}</FieldError>
              ) : (
                f.subjectKind === "project" &&
                !admin && (
                  <FieldDescription>
                    For your project's agents, up to {grantMaxLabel(server.project_grant_max).toLowerCase()}.
                  </FieldDescription>
                )
              )}
            </Field>
            {groupBlocked ? (
              <Locked feature="groups" size="compact" />
            ) : groupForm && GroupRule ? (
              <GroupRule serverId={server.id} onAdded={onDone} />
            ) : (
              <>
                <FieldSet>
                  <FieldLegend variant="label">Tools</FieldLegend>
                  <ToggleGroup
                    type="single"
                    variant="outline"
                    size="sm"
                    value={f.tools}
                    onValueChange={(v) => v && set({ tools: v as ToolsKind })}
                    aria-label="Which tools"
                  >
                    <ToggleGroupItem value="risk">Up to a risk</ToggleGroupItem>
                    <ToggleGroupItem value="named">Named tools</ToggleGroupItem>
                    <ToggleGroupItem value="all">All tools</ToggleGroupItem>
                  </ToggleGroup>
                  {f.tools === "risk" && (
                    <Field>
                      <Dropdown
                        aria-label="Highest risk"
                        value={f.riskMax}
                        onChange={(v) => set({ riskMax: v as RuleRisk })}
                      >
                        {RISKS.filter((r) => r.id !== "unreviewed").map((r) => (
                          <Option key={r.id} value={r.id}>
                            {`Up to ${r.label.toLowerCase()}`}
                          </Option>
                        ))}
                      </Dropdown>
                      <FieldDescription>Tools nobody reviewed are never covered by risk.</FieldDescription>
                    </Field>
                  )}
                  {f.tools === "named" &&
                    (tools.length === 0 ? (
                      <FieldDescription>No tools seen yet: they appear once an agent lists them.</FieldDescription>
                    ) : (
                      <Field data-invalid={!!errs.tools || undefined}>
                        <ul className="grid max-h-60 gap-2 overflow-auto rounded-md border p-3" aria-label="Tools">
                          {[...tools]
                            .sort((a, b) => a.name.localeCompare(b.name))
                            .map((t) => {
                              const on = f.toolNames.includes(t.name);
                              return (
                                <li key={t.name} className="flex items-center gap-2">
                                  <Checkbox
                                    id={`rule-tool-${t.name}`}
                                    checked={on}
                                    onCheckedChange={(c) =>
                                      set({
                                        toolNames: c
                                          ? [...f.toolNames, t.name]
                                          : f.toolNames.filter((n) => n !== t.name),
                                      })
                                    }
                                  />
                                  <label htmlFor={`rule-tool-${t.name}`} className="mono text-sm">
                                    {t.name}
                                  </label>
                                  <span className="ml-auto">
                                    <RiskBadge risk={t.risk} />
                                  </span>
                                </li>
                              );
                            })}
                        </ul>
                        {errs.tools && <FieldError>{errs.tools}</FieldError>}
                      </Field>
                    ))}
                  {f.tools === "all" && (
                    <FieldDescription>Every tool, reviewed or not, and any the server adds later.</FieldDescription>
                  )}
                </FieldSet>
                <FieldSet>
                  <FieldLegend variant="label">Effect</FieldLegend>
                  <ToggleGroup
                    type="single"
                    variant="outline"
                    size="sm"
                    value={f.effect}
                    onValueChange={(v) => v && set({ effect: v as Effect })}
                    aria-label="Effect"
                  >
                    {effects.map((e) => (
                      <ToggleGroupItem key={e.id} value={e.id}>
                        {e.label}
                      </ToggleGroupItem>
                    ))}
                  </ToggleGroup>
                  <FieldDescription>{EFFECTS.find((e) => e.id === f.effect)?.about}</FieldDescription>
                </FieldSet>
                <DatePicker
                  label="Expires (optional)"
                  value={f.expires}
                  min={tomorrow}
                  presets={[7, 30, 90]}
                  error={errs.expires}
                  help="Leave empty to keep it until someone deletes it."
                  onChange={(expires) => set({ expires })}
                />
                <TextField
                  id="rule-reason"
                  label="Reason (optional)"
                  mono={false}
                  value={f.reason}
                  placeholder="Why this rule exists"
                  onChange={(reason) => set({ reason })}
                />
              </>
            )}
            {failed && (
              <Alert variant="destructive">
                <AlertDescription>{failed}</AlertDescription>
              </Alert>
            )}
          </SheetBody>
          <SheetFooter className="flex-row border-t">
            {!groupForm && (
              <Button type="submit" disabled={busy || groupBlocked}>
                Add rule
              </Button>
            )}
            <Button variant="outline" type="button" onClick={onClose}>
              Cancel
            </Button>
          </SheetFooter>
        </SheetForm>
      </SheetContent>
    </Sheet>
  );
}

function RulesTab({
  server,
  tools,
  rules,
  setRules,
  say,
}: {
  server: McpServer;
  tools: McpServerTool[];
  rules: McpRule[];
  setRules: (f: (r: McpRule[]) => McpRule[]) => void;
  say: (note: string) => void;
}) {
  const [adding, setAdding] = useState(false);
  const [removing, setRemoving] = useState<McpRule | null>(null);
  const remove = (r: McpRule) =>
    call((x) => x.deleteMcpRule(server.id, r.id)).then(
      () => {
        setRules((l) => l.filter((x) => x.id !== r.id));
        say("Rule deleted. The gateway applies it within seconds.");
      },
      (e: Error) => {
        warn(e.message);
        throw e;
      },
    );
  return (
    <>
      <Head
        title="Access rules"
        sub="Who may call which tools. No rule means no access, for owners and admins too. A deny wins over everything; otherwise the most specific rule decides."
      >
        <Button type="button" onClick={() => setAdding(true)}>
          <Icon name="plus" />
          Add a rule
        </Button>
      </Head>
      {adding && (
        <RuleSheet
          server={server}
          tools={tools}
          onClose={() => setAdding(false)}
          onDone={(r) => {
            setAdding(false);
            setRules((l) => [...l, r]);
            say(`${ruleLabel(r)} for ${subjectInText(r, subjectName)}`);
          }}
        />
      )}
      <ConfirmDialog
        danger
        open={!!removing}
        onClose={() => setRemoving(null)}
        onConfirm={() => (removing ? remove(removing) : undefined)}
        title="Delete this rule?"
        confirmLabel="Delete"
      >
        {removing ? `${ruleLabel(removing)}, for ${subjectInText(removing, subjectName)}.` : ""} Agents it let in lose
        those tools within seconds, unless another rule covers them.
      </ConfirmDialog>
      {rules.length === 0 ? (
        <Empty icon="shield">No rules yet. Until you add one, no agent can see or call this server's tools.</Empty>
      ) : (
        rulesBySubject(rules).map((g) => (
          <section
            key={g.key}
            className="mb-6"
            aria-label={subjectLabel({ subject_kind: g.kind, subject_id: g.id }, subjectName)}
          >
            <SectionHead>
              <h3 className="m-0 text-sm font-semibold">
                {subjectLabel({ subject_kind: g.kind, subject_id: g.id }, subjectName)}
              </h3>
              <span className="n">{plural(g.rules.length, "rule")}</span>
            </SectionHead>
            <ul className="grid gap-2">
              {g.rules.map((r) => (
                <li key={r.id}>
                  <Item variant="outline" className="flex-nowrap items-start gap-3 px-3 py-2.5">
                    <ItemContent>
                      <ItemTitle className="flex flex-wrap items-center gap-2">
                        <EffectBadge effect={r.effect} />
                        <span>{toolsLabel(r)}</span>
                        {expired(r) && <Pill tone="danger">Expired</Pill>}
                      </ItemTitle>
                      <ItemDescription>
                        {[
                          r.reason,
                          r.expires_at && !expired(r) ? `Ends ${pickedDate(r.expires_at)}` : null,
                          `Added by ${personName(r.created_by)} ${ago(secs(r.created_at))}`,
                        ]
                          .filter(Boolean)
                          .join(" · ")}
                      </ItemDescription>
                    </ItemContent>
                    <ItemActions>
                      <RowActions
                        name={ruleLabel(r)}
                        actions={[{ label: "Delete", danger: true, run: () => setRemoving(r) }]}
                      />
                    </ItemActions>
                  </Item>
                </li>
              ))}
            </ul>
          </section>
        ))
      )}
    </>
  );
}

function CheckTab({ server, rules }: { server: McpServer; rules: McpRule[] }) {
  const [agent, setAgent] = useState(agents[0]?.name ?? "");
  const [result, setResult] = useState<McpAccessCheck | null>(null);
  const [busy, setBusy] = useState(false);
  const [failed, setFailed] = useState("");
  const check = () => {
    setBusy(true);
    setFailed("");
    call((r) => r.checkMcpAccess(server.id, subjectId("agent", agent))).then(
      (c) => {
        setBusy(false);
        setResult(c);
      },
      (e: Error & { status?: number }) => {
        setBusy(false);
        setResult(null);
        setFailed(
          e.status === 404
            ? "You can check your own agents and the agents of your projects. Ask an owner or admin to check this one."
            : e.message,
        );
      },
    );
  };
  const decidedBy = (ruleId: string | null, reason: string | null) => {
    const r = ruleId ? rules.find((x) => x.id === ruleId) : undefined;
    if (r) return `${ruleLabel(r)}, for ${subjectInText(r, subjectName)}`;
    return reasonLabel(reason) || "—";
  };
  return (
    <>
      <Head
        title="Check access"
        sub="Pick an agent to see what it gets on each tool now, and the rule that decided. Nothing is called. Owners and admins check any agent; anyone else, their own agents and their projects' agents."
      />
      {agents.length === 0 ? (
        <Empty icon="s_claude">No agents yet. Connect one under Agents first.</Empty>
      ) : (
        <div className="mb-5 flex flex-wrap items-end gap-3">
          <Field className="w-72">
            <FieldLabel htmlFor="check-agent">Agent</FieldLabel>
            <Dropdown
              id="check-agent"
              value={agent}
              onChange={(v) => {
                setAgent(v);
                setResult(null);
              }}
            >
              {agents.map((a) => (
                <Option key={a.name} value={a.name}>
                  {a.name}
                </Option>
              ))}
            </Dropdown>
          </Field>
          <Button type="button" onClick={check} disabled={busy || !agent}>
            Check
          </Button>
        </div>
      )}
      <Problem message={failed} />
      {result && (
        <>
          <Alert className="mb-4" variant={result.reachable ? "default" : "destructive"}>
            <AlertDescription>
              {result.reachable
                ? `${agent} sees ${server.display_name} and ${plural(
                    result.tools.filter((t) => t.decision !== "hide").length,
                    "tool",
                  )}.`
                : `${agent} does not see ${server.display_name} at all.`}
            </AlertDescription>
          </Alert>
          {result.tools.length > 0 && (
            <div className="table-wrap">
              <Table aria-label={`What ${agent} gets`}>
                <TableHeader>
                  <TableRow>
                    <TableHead>Tool</TableHead>
                    <TableHead>Decision</TableHead>
                    <TableHead>Why</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {result.tools.map((t) => (
                    <TableRow key={t.name}>
                      <TableCell className="mono">{t.name}</TableCell>
                      <TableCell>
                        <Badge
                          variant={
                            t.decision === "hide" ? "outline" : t.decision === "approve" ? "secondary" : "default"
                          }
                        >
                          {decisionLabel(t.decision)}
                        </Badge>
                      </TableCell>
                      <TableCell className="small text-muted-foreground">{decidedBy(t.rule_id, t.reason)}</TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </div>
          )}
        </>
      )}
    </>
  );
}

function SettingsTab({
  server,
  setServer,
  say,
}: {
  server: McpServer;
  setServer: (s: McpServer) => void;
  say: (note: string) => void;
}) {
  const [f, setF] = useState(() => formFromServer(server));
  const [tried, setTried] = useState(false);
  const [busy, setBusy] = useState(false);
  const [failed, setFailed] = useState("");
  const [deleting, setDeleting] = useState(false);
  const [servers, setServers] = useState<McpServer[]>([server]);
  // Who runs the server day to day: a page that only a build with it has (see ../paid.ts).
  const Steward = paid.pages["mcp/server-steward"];
  useEffect(() => {
    call((r) => r.listMcpServers()).then(setServers, () => undefined);
  }, []);
  const { all, offered } = useCredentialSecrets(servers, server.id);
  const set = (p: Partial<ServerForm>) => setF((x) => ({ ...x, ...p }));
  const errs = tried ? formProblems(f, true) : {};
  const patch = serverPatch(server, f);
  const changed = Object.keys(patch).length > 0;
  const current = all.find((s) => s.id === server.secret_id);
  const save = (e: FormEvent) => {
    e.preventDefault();
    setTried(true);
    if (Object.keys(formProblems(f, true)).length || !changed) return;
    setBusy(true);
    setFailed("");
    call((r) => r.updateMcpServer(server.id, patch)).then(
      (next) => {
        setBusy(false);
        setServer(next);
        setF(formFromServer(next));
        setTried(false);
        say(`Saved ${next.display_name}`);
      },
      (err: Error) => {
        setBusy(false);
        setFailed(err.message);
      },
    );
  };
  const toggle = (enabled: boolean) =>
    call((r) => r.updateMcpServer(server.id, { enabled })).then(
      (next) => {
        setServer(next);
        say(enabled ? `${next.display_name} is on` : `${next.display_name} is off: agents lose its tools at once`);
      },
      (err: Error) => warn(err.message),
    );
  const [logoBusy, setLogoBusy] = useState(false);
  const [logoFailed, setLogoFailed] = useState("");
  const putLogo = (icon: string | null) => {
    setLogoBusy(true);
    setLogoFailed("");
    call((r) => r.setMcpServerIcon(server.id, icon)).then(
      (next) => {
        setLogoBusy(false);
        setServer(next);
        say(icon ? `New logo for ${next.display_name}` : `Removed the logo of ${next.display_name}`);
      },
      (err: Error) => {
        setLogoBusy(false);
        setLogoFailed(err.message);
      },
    );
  };
  const remove = () =>
    call((r) => r.deleteMcpServer(server.id)).then(
      () => {
        say(`Deleted ${server.display_name}. Agents lost its tools.`);
        location.hash = BASE;
      },
      (err: Error) => {
        warn(err.message);
        throw err;
      },
    );

  return (
    <>
      <Head title="Settings" sub="The server's name, address and how the gateway signs in." />
      <Item variant="outline" className="mb-6 max-w-2xl">
        <ItemContent>
          <ItemTitle>Turned {server.enabled ? "on" : "off"}</ItemTitle>
          <ItemDescription>
            Off hides every tool from every agent at once, whatever the rules say. The rules stay.
          </ItemDescription>
        </ItemContent>
        <ItemActions>
          <Switch label="Server on" checked={server.enabled} onChange={(on) => void toggle(on)} />
        </ItemActions>
      </Item>
      <form className="grid max-w-2xl gap-6" onSubmit={save} aria-label="Server settings" noValidate>
        {server.catalog_key ? (
          <Field>
            <FieldLabel>Logo</FieldLabel>
            <div className="flex items-center gap-3">
              <ServerLogo catalogKey={server.catalog_key} name={server.display_name} size={40} />
              <FieldDescription>{server.display_name}'s own logo, set by the catalog.</FieldDescription>
            </div>
          </Field>
        ) : (
          <Field>
            <FieldLabel>Logo</FieldLabel>
            <AvatarUpload
              name={server.display_name}
              src={server.icon}
              shape="square"
              hint="Optional. Shown beside the server's name. PNG, JPEG or WebP; saved as soon as you pick it."
              busy={logoBusy}
              error={logoFailed || undefined}
              onChange={putLogo}
              onRemove={() => putLogo(null)}
            />
          </Field>
        )}
        <TextField
          id="mcp-name"
          label="Name"
          mono={false}
          value={f.displayName}
          error={errs.displayName}
          onChange={(displayName) => set({ displayName })}
        />
        {server.catalog_key ? (
          <Field>
            <FieldLabel>Address</FieldLabel>
            <p className="mono text-sm">{server.url}</p>
            <FieldDescription>Set by the catalog. Agents reach it at /mcp/upstream/{server.slug}.</FieldDescription>
          </Field>
        ) : (
          <TextField
            id="mcp-url"
            label="Address"
            value={f.url}
            error={errs.url}
            hint={`Agents reach it at /mcp/upstream/${server.slug}.`}
            onChange={(url) => set({ url })}
          />
        )}
        <CredentialFields
          f={f}
          set={set}
          errs={errs}
          secrets={all}
          offered={current && !offered.includes(current) ? [current, ...offered] : offered}
          fixedAuth={!!server.catalog_key}
        />
        {f.auth === "secret_header" && f.secretVersion && (
          <FieldDescription className="-mt-4">Uses version {f.secretVersion} of the secret.</FieldDescription>
        )}
        <GrantMaxField value={f.grantMax} onChange={(grantMax) => set({ grantMax })} />
        {failed && (
          <Alert variant="destructive">
            <AlertDescription>{failed}</AlertDescription>
          </Alert>
        )}
        <div className="flex gap-2">
          <Button type="submit" disabled={busy || !changed}>
            Save changes
          </Button>
          <Button type="button" variant="outline" disabled={!changed} onClick={() => setF(formFromServer(server))}>
            Undo
          </Button>
        </div>
      </form>
      {Steward && <Steward serverId={server.id} />}
      <SectionHead spaced>
        <h2>Delete this server</h2>
      </SectionHead>
      <p className="mb-3 max-w-2xl text-sm text-muted-foreground">
        Agents lose its tools at once, and its rules and tool reviews are deleted. The secret stays.
      </p>
      <Button type="button" variant="destructive" onClick={() => setDeleting(true)}>
        Delete server
      </Button>
      <ConfirmDialog
        danger
        open={deleting}
        onClose={() => setDeleting(false)}
        onConfirm={remove}
        title={`Delete ${server.display_name}?`}
        confirmLabel="Delete"
      >
        Agents lose its tools at once, and its rules are deleted. This cannot be undone.
      </ConfirmDialog>
    </>
  );
}

function ServerPage({ id, tab, say }: { id: string; tab: Tab; say: (note: string) => void }) {
  const admin = viewerIsAdmin();
  const [server, setServer] = useState<McpServer | null>(null);
  const [tools, setTools] = useState<McpServerTool[]>([]);
  const [rules, setRules] = useState<McpRule[]>([]);
  const [failed, setFailed] = useState("");
  const [part, setPart] = useState("");
  const load = useCallback(() => {
    call((r) => r.getMcpServer(id)).then(setServer, (e: Error) => setFailed(e.message));
    // A tab whose read is refused says why; the others still work.
    call((r) => r.listMcpServerTools(id)).then(setTools, (e: Error) => setPart(e.message));
    call((r) => r.listMcpRules(id)).then(setRules, (e: Error) => setPart(e.message));
  }, [id]);
  useEffect(load, [load]);
  const tabs = TABS.filter(([k]) => k !== "settings" || admin);
  const at: Tab = tabs.some(([k]) => k === tab) ? tab : "tools";
  const [checking, setChecking] = useState(false);
  const checkNow = () => {
    if (!server) return;
    setChecking(true);
    call((r) => r.checkMcpServerConnection(server.id))
      .then(
        (s) => {
          setServer(s);
          say(s.status === "active" ? `${s.display_name} answered` : `${s.display_name}: ${STATUS[s.status][0]}`);
          call((r) => r.listMcpServerTools(s.id)).then(setTools, () => undefined);
        },
        (e: Error) => say(e.message),
      )
      .finally(() => setChecking(false));
  };

  if (failed)
    return (
      <section>
        <Crumbs trail={[["MCP servers", BASE], ["Not found"]]} />
        <Problem message={failed} />
      </section>
    );
  if (!server) return <Loader />;
  return (
    <section>
      <Crumbs trail={[["MCP servers", BASE], [server.display_name]]} />
      <Head
        title={server.display_name}
        sub={
          <span className="flex items-center gap-2">
            <ServerLogo catalogKey={server.catalog_key} icon={server.icon} name={server.display_name} size={24} />
            <span className="mono text-xs">
              /mcp/upstream/{server.slug} → {server.url}
            </span>
          </span>
        }
      >
        <StatusPill server={server} />
        {admin && (
          <Button type="button" variant="outline" size="sm" disabled={checking} onClick={checkNow}>
            {checking && <Spinner />}
            {checking ? "Checking…" : "Check now"}
          </Button>
        )}
      </Head>
      {server.check_problem && (server.status === "failing" || server.status === "needs_sign_in") && (
        <Alert variant="destructive" className="mb-4">
          <AlertTitle>{STATUS[server.status][0]}</AlertTitle>
          <AlertDescription>{sentence(server.check_problem)}</AlertDescription>
        </Alert>
      )}
      <PageTabs
        label={server.display_name}
        current={at}
        className="mb-5"
        items={tabs.map(([k, label]) => ({
          id: k,
          href: `${BASE}/${server.id}/${k}`,
          label: (
            <>
              {label}
              {k === "tools" && tools.some((t) => t.risk === "unreviewed") && (
                <span className="n">{tools.filter((t) => t.risk === "unreviewed").length}</span>
              )}
              {k === "rules" && <span className="n">{rules.length}</span>}
            </>
          ),
        }))}
      />
      {server.auth === "secret_header" && !server.credential_hidden && !server.secret_id && (
        <Alert variant="destructive" className="mb-4">
          <AlertDescription>
            Its secret was deleted, so the gateway serves nothing. {admin ? "Pick another in Settings." : ""}
          </AlertDescription>
        </Alert>
      )}
      {server.require_secret_grant && (
        <Alert className="mb-4">
          <AlertDescription>Moved from a gateway binding: an agent also needs a grant on its secret.</AlertDescription>
        </Alert>
      )}
      <Problem message={part} />
      {at === "tools" && <ToolsTab server={server} tools={tools} setTools={setTools} say={say} />}
      {at === "rules" && <RulesTab server={server} tools={tools} rules={rules} setRules={setRules} say={say} />}
      {at === "check" && <CheckTab server={server} rules={rules} />}
      {at === "settings" && <SettingsTab key={server.updated_at} server={server} setServer={setServer} say={say} />}
    </section>
  );
}

/** Page: the list, or one server's tab (`sub` is `<id>/<tab>`). */
export function McpServers({ sub, say }: PageProps) {
  const [id, tab] = (sub ?? "").split("/");
  if (id) return <ServerPage key={id} id={decodeURIComponent(id)} tab={(tab ?? "tools") as Tab} say={say} />;
  return <ServerList say={say} />;
}

/**
 * Page: requests for a new server or for access. The inbox comes from a build that has it
 * (`paid.pages["mcp/requests"]`), and the menu lists this page only then; an address typed by hand says it is not here.
 */
export function McpRequests(props: PageProps) {
  const Inbox = paid.pages["mcp/requests"];
  // A build with the inbox on a plan without requests: say which plan has them, rather than forms the API refuses.
  const locked = useLocked("mcpRequests");
  if (Inbox && locked)
    return (
      <section>
        <Head title="Requests" sub="Requests for a new MCP server or for access to one." />
        <Locked feature="mcpRequests" />
      </section>
    );
  if (Inbox) return <Inbox {...props} />;
  return (
    <section>
      <Head title="Requests" sub="Requests for a new MCP server or for access to one." />
      <Empty icon="token">This build has no requests inbox. Owners and admins connect servers and write rules.</Empty>
    </section>
  );
}

export const pages: Pages = { "access/mcp-servers": McpServers, "access/mcp-requests": McpRequests };
