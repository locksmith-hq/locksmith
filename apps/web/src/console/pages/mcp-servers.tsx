// Smith MCP > MCP servers: the remote MCP servers agents use through the gateway. The gateway signs in to each with one secret, so
// no agent ever holds the credential. A person reviews each tool's risk, and access rules say which agents may call
// which tools: each server's default access covers reviewed tools, and exceptions allow, ask approval or deny beyond it.
// Addresses: #/access/mcp-servers, and #/access/mcp-servers/<id>/<tab> for one server.
import { pickedDate } from "../time";
import { DocsLink } from "../docs";
import { ConnectionTest } from "@locksmith-hq/ui/connection-test";
import { Alert, AlertDescription, AlertTitle } from "@locksmith-hq/ui/alert";
import { Badge } from "@locksmith-hq/ui/badge";
import { Button } from "@locksmith-hq/ui/button";
import { Checkbox } from "@locksmith-hq/ui/checkbox";
import { ClampedText } from "@locksmith-hq/ui/clamped-text";
import { ConfirmDialog } from "@locksmith-hq/ui/confirm-dialog";
import { DatePicker } from "@locksmith-hq/ui/date-picker";
import { Field, FieldDescription, FieldError, FieldLabel, FieldLegend, FieldSet } from "@locksmith-hq/ui/field";
import { Input } from "@locksmith-hq/ui/input";
import { InputGroup, InputGroupAddon, InputGroupInput, InputGroupText } from "@locksmith-hq/ui/input-group";
import { Item, ItemActions, ItemContent, ItemDescription, ItemTitle } from "@locksmith-hq/ui/item";
import { Loader } from "@locksmith-hq/ui/loader";
import { Pill } from "@locksmith-hq/ui/pill";
import { Spinner } from "@locksmith-hq/ui/spinner";
import { Textarea } from "@locksmith-hq/ui/textarea";
import { RowActions } from "@locksmith-hq/ui/row-actions";
import { FormSteps } from "../FormSteps";
import { Modal, ModalBody, ModalClose, ModalDescription, ModalFooter, ModalHeader, ModalTitle } from "../Modal";
import { AvatarUpload } from "@locksmith-hq/ui/avatar-upload";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@locksmith-hq/ui/table";
import { PageTabs } from "@locksmith-hq/ui/page-tabs";
import { FilterBar, type FilterValue } from "@locksmith-hq/ui/filter-bar";
import { ToggleGroup, ToggleGroupItem } from "@locksmith-hq/ui/toggle-group";
import { Card, CardAction, CardContent, CardDescription, CardHeader, CardTitle } from "@locksmith-hq/ui/card";
import type {
  McpAccessCheck,
  McpAccessPreview,
  McpAccessPreviewRequest,
  McpCatalogEntry,
  McpDefaultAccess,
  McpDefaultEffect,
  McpProbe,
  McpRegistryServer,
  McpRule,
  McpServer,
  McpServerTool,
  McpToolRisk,
  NewMcpRule,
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
  UnderTabs,
  agents,
  ago,
  members,
  plural,
  secrets,
  warn,
  type PageProps,
  type Pages,
} from "../kit";
import { paid } from "../paid";
import { GateBadge, Locked, useLocked } from "../plans";
import { sessions, viewer } from "../data";
import { can } from "../permissions";
import { useBindings } from "./bindings-data";
import { useSecrets, type Secret } from "./gateway-data";
import {
  CALLER_KINDS,
  DEFAULT_EFFECTS,
  EFFECTS,
  GRANT_MAX,
  GRANT_MAX_ABOUT,
  HIDE_ALL,
  HOLD_ALL,
  PLAN_FEATURE,
  KIND_CHOICES,
  OPERATIONS,
  type Operation,
  SAMPLE_CATALOG,
  SAMPLE_REGISTRY,
  SUBJECTS,
  blankRule,
  decisionLabel,
  defaultEffectLabel,
  defaultsSummary,
  effectLabel,
  expired,
  formFromCatalog,
  formFromProbe,
  formFromRegistry,
  formFromServer,
  formProblems,
  grantMaxLabel,
  localDay,
  newRuleBody,
  newServerBody,
  previewSummary,
  problemOf,
  REVIEWED_RISKS,
  reasonLabel,
  serverIssues,
  STATUS_LABEL,
  hintsAbove,
  operationLabel,
  operationOf,
  ruleLabel,
  ruleProblems,
  rulesBySubject,
  sampleCheck,
  samplePreview,
  sameDefaults,
  sampleState,
  serverPatch,
  signedIn,
  signInChoices,
  slugify,
  subjectInText,
  subjectLabel,
  isSkill,
  skillName,
  skillNotices,
  toolNotices,
  toolsInReviewOrder,
  toolsToReview,
  changedSinceReview,
  changesSinceReview,
  hintsText,
  holdsChanges,
  lastChange,
  disconnectedSince,
  toolsLabel,
  type Effect,
  type RuleForm,
  type RuleRisk,
  type ServerForm,
  type SignInChoice,
  type SubjectKind,
  type ToolsKind,
} from "./mcp-servers-data";
import { sampleAgentAccess, sampleCallEvents, sampleMap, sampleRulesNaming } from "./mcp-access-data";
import { AccountsTab, sampleAccounts } from "./McpAccounts";
import { McpSignIn } from "./McpSignIn";
import { SecretPicker } from "./secret-picker";
import { ServerLogo } from "./mcp-logo";
import { SubjectDropdown, ToolChangesCard } from "./McpToolChanges";
import { McpDirectory } from "./mcp-directory";

const BASE = "#/access/mcp-servers";
const secs = (iso: string) => Math.floor(Date.parse(iso) / 1000);

const STATUS = STATUS_LABEL;

/**
 * What is wrong with a server, each line with its fix. The status stays one word; this says why, and the server goes
 * back to Connected by itself once the fix lands.
 */
function Issues({
  server,
  admin,
  checking,
  onCheck,
}: {
  server: McpServer;
  admin: boolean;
  checking: boolean;
  onCheck: () => void;
}) {
  const issues = serverIssues(server);
  if (!issues.length) return null;
  const [label] = STATUS[server.status];
  return (
    <Alert variant={issues.every((i) => i.id === "disabled") ? "default" : "destructive"} className="mb-4">
      <AlertTitle>
        {server.enabled ? label : "Disabled"}:{" "}
        {issues.length === 1 ? "1 thing to fix" : `${issues.length} things to fix`}
      </AlertTitle>
      <AlertDescription>
        <ul className="mt-1 grid w-full gap-2">
          {issues.map((i) => (
            <li key={i.id} className="flex flex-wrap items-center justify-between gap-3">
              <span>{i.text}</span>
              {admin &&
                (i.fix === "check" ? (
                  <Button type="button" variant="outline" size="sm" disabled={checking} onClick={onCheck}>
                    {checking && <Spinner />}
                    {i.fixLabel}
                  </Button>
                ) : (
                  <Button asChild variant="outline" size="sm">
                    <a href={`${BASE}/${server.id}/settings`}>{i.fixLabel}</a>
                  </Button>
                ))}
            </li>
          ))}
        </ul>
        {!admin && <p className="mt-2">An admin can fix this.</p>}
      </AlertDescription>
    </Alert>
  );
}

/** The server's status, with when it was last checked and what went wrong on hover. */
function StatusPill({ server }: { server: McpServer }) {
  const [label, tone] = STATUS[server.status];
  const when = server.checked_at ? `Checked ${ago(secs(server.checked_at))}` : "Never checked";
  const base = server.check_problem ? `${when}: ${server.check_problem}` : when;
  const title = server.disconnected_at ? `${disconnectedSince(server.disconnected_at)} ${base}` : base;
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
  | "startMcpSignIn"
  | "listMcpAccounts"
  | "startMcpAccountSignIn"
  | "updateMcpAccount"
  | "deleteMcpAccount"
  | "setMcpAgentAccount"
  | "setMcpServerIcon"
  | "deleteMcpServer"
  | "listMcpServerTools"
  | "reviewMcpTool"
  | "listMcpRules"
  | "createMcpRule"
  | "deleteMcpRule"
  | "checkMcpAccess"
  | "previewMcpAccess"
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
  listMcpRegistry: async (search) => ({
    items: SAMPLE_REGISTRY.filter((e) => e.title.toLowerCase().includes((search ?? "").toLowerCase())),
    next_cursor: null,
    mirrored_at: null,
  }),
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
      secret_version: body.credential.secret_version ?? null,
      header: body.credential.header ?? null,
      template: body.credential.template ?? null,
      require_secret_grant: false,
      enabled: body.enabled ?? true,
      project_grant_max: body.project_grant_max ?? "read",
      default_access: body.default_access ?? HIDE_ALL,
      steward_group_id: null,
      icon: body.icon ?? null,
      status: "active",
      checked_at: now(),
      check_problem: null,
      disconnected_at: null,
      credential_hidden: false,
      my_sign_in: body.credential.auth === "oauth" ? "connected" : null,
      user_input: { forms: true, links: false, link_domains: [], dynamic_skills: false },
      when_tool_changes: HOLD_ALL,
      created_by: viewer()?.email ?? null,
      created_at: now(),
      updated_at: now(),
    };
    const rows = sampleRows();
    rows.servers.push(s);
    rows.tools[s.id] = [];
    rows.rules[s.id] = [];
    if (s.auth === "oauth")
      rows.accounts[s.id] = {
        items: [{ id: "acc-1", name: "Account", is_default: true, status: "connected", signed_in_at: now() }],
        agents: [],
      };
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
      ...(p.default_access != null ? { default_access: p.default_access } : {}),
      ...(p.user_input != null ? { user_input: p.user_input } : {}),
      ...(p.when_tool_changes != null
        ? {
            when_tool_changes: {
              ...p.when_tool_changes,
              exceptions: p.when_tool_changes.exceptions.map((e) => ({ ...e, subject_id: e.subject_id ?? null })),
            },
          }
        : {}),
      ...(c
        ? {
            auth: c.auth,
            secret_id: c.secret_id ?? null,
            secret_version: c.secret_version ?? null,
            header: c.header ?? null,
            template: c.template ?? null,
            my_sign_in: c.auth === "oauth" ? "connected" : null,
          }
        : {}),
      updated_at: now(),
    });
    return { ...s };
  },
  checkMcpServerConnection: async (id) => {
    const s = sampleRows().servers.find((x) => x.id === id);
    if (!s) return notFound();
    Object.assign(s, {
      status: s.enabled ? "active" : "paused",
      checked_at: now(),
      check_problem: null,
      disconnected_at: null,
    });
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
  ...sampleAccounts(() => sampleRows()),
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
    Object.assign(t, { risk, reviewed_by: viewer()?.email ?? null, reviewed_at: now() });
    return { ...t };
  },
  listMcpRules: async (id) => [...(sampleRows().rules[id] ?? [])],
  createMcpRule: async (id, body) => {
    if (body.subject_kind === "group")
      return Promise.reject(
        Object.assign(new Error("Rules for a group are part of the Team plan."), { problem: { type: PLAN_FEATURE } }),
      );
    const r = sampleRule(id, body, `rule-${Date.now()}`);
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
  previewMcpAccess: async (id, body) => {
    const rows = sampleRows();
    const s = rows.servers.find((x) => x.id === id);
    if (!s) return notFound();
    return samplePreview(
      s,
      rows.tools[id] ?? [],
      rows.rules[id] ?? [],
      agents.map((a) => a.name),
      {
        default_access: body.default_access ?? null,
        add_rule: body.add_rule ? sampleRule(id, body.add_rule, "rule-preview") : null,
        remove_rule_id: body.remove_rule_id ?? null,
      },
    );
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

function sampleRule(serverId: string, body: NewMcpRule, id: string): McpRule {
  return {
    id,
    server_id: serverId,
    subject_kind: body.subject_kind,
    subject_id: body.subject_id ?? null,
    tools: body.tools,
    risk_max: body.risk_max ?? null,
    tool_names: body.tool_names ?? [],
    effect: body.effect,
    guardrail: body.effect === "deny" && body.guardrail !== false,
    expires_at: body.expires_at ?? null,
    reason: body.reason ?? null,
    created_by: viewer()?.email ?? null,
    created_at: now(),
  };
}

/** One call: the API's answer, or the sample's. Rejects with the message to show, the problem type kept on it. */
export function call<T>(f: (r: Api) => Promise<T>): Promise<T> {
  return isLive() ? (send(f) as Promise<T>) : f(sampleApi);
}

// ---------------------------------------------------------------------------------------------------------------
// Who the viewer is, and names for the ids the API answers with.

/** Adds, repoints and removes servers. */
const managesServers = () => can("mcp.servers");
/** Sets every server's rules and defaults, and reviews its tools; anyone may add the narrower rules the API lets them. */
const setsRules = () => can("mcp.rules");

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
  return { all: secs, offered: secs.filter((s) => !used.has(s.id) && !s.cloudRole) };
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

function OperationBadge({ operation }: { operation: Operation }) {
  return (
    <Badge variant={operation === "destructive" ? "destructive" : operation === "write" ? "secondary" : "outline"}>
      {operationLabel(operation)}
    </Badge>
  );
}

/** A tool's reviewed operation, or that nobody reviewed it. */
function RiskBadge({ risk }: { risk: McpToolRisk }) {
  return risk === "unreviewed" ? <Pill tone="warning">Not reviewed</Pill> : <OperationBadge operation={risk} />;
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
  required,
}: {
  id: string;
  label: string;
  value: string;
  onChange: (v: string) => void;
  error?: string;
  hint?: ReactNode;
  placeholder?: string;
  mono?: boolean;
  /** Must be filled in: a star follows the label. */
  required?: boolean;
}) {
  return (
    <Field data-invalid={!!error || undefined}>
      <FieldLabel htmlFor={id} required={required}>
        {label}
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

const ALL_CHOICES: readonly SignInChoice[] = ["oauth", "secret_header", "none"];
const SIGN_IN_LABEL: Record<SignInChoice, string> = {
  oauth: "OAuth",
  secret_header: "A secret in a header",
  none: "No sign-in",
};

/** How the gateway signs in: each user's own account (OAuth), one secret in a header, or nothing. A catalog server
 * offers only the ways it has. */
function CredentialFields({
  f,
  set,
  errs,
  secrets,
  offered,
  hint,
  choices,
}: {
  f: ServerForm;
  set: (p: Partial<ServerForm>) => void;
  errs: ReturnType<typeof formProblems>;
  secrets: readonly Secret[];
  offered: readonly Secret[];
  hint?: string;
  choices: readonly SignInChoice[];
}) {
  const chosen = secrets.find((s) => s.id === f.secretId);
  const url = f.url.trim();
  return (
    <FieldSet>
      <FieldLegend>How the gateway signs in</FieldLegend>
      {choices.length > 1 && (
        <ToggleGroup
          type="single"
          variant="outline"
          size="sm"
          value={f.auth}
          onValueChange={(v) => v && set({ auth: v as ServerForm["auth"] })}
          aria-label="Sign-in"
        >
          {choices.map((c) => (
            <ToggleGroupItem key={c} value={c}>
              {SIGN_IN_LABEL[c]}
            </ToggleGroupItem>
          ))}
        </ToggleGroup>
      )}
      {f.auth === "oauth" ? (
        <Field data-invalid={!!errs.signIn || undefined}>
          <FieldDescription>Each user signs in with their own account, and their agents use it.</FieldDescription>
          <McpSignIn
            key={url}
            name={f.displayName.trim() || "the server"}
            ownClient
            done={signedIn(f)}
            start={(client) =>
              call((r) =>
                r.startMcpSignIn({
                  ...(f.catalogKey ? { catalog_key: f.catalogKey } : { url }),
                  ...(client ? { client } : {}),
                }),
              )
            }
            onDone={(flow) => set({ flowId: flow.id, signedInUrl: url })}
          />
          {errs.signIn && <FieldError>{errs.signIn}</FieldError>}
        </Field>
      ) : f.auth === "secret_header" ? (
        <>
          <Field data-invalid={!!errs.secret || undefined}>
            <FieldLabel required id="mcp-secret">
              Secret
            </FieldLabel>
            <SecretPicker
              chosen={chosen}
              offered={offered}
              onPick={(s) => set({ secretId: s.id, secretVersion: null })}
              onClear={() => set({ secretId: "", secretVersion: null })}
            />
            {errs.secret ? (
              <FieldError>{errs.secret}</FieldError>
            ) : (
              <FieldDescription>
                {hint ? `${hint}. ` : ""}Agents never see it. A secret used by a binding or another server is not
                listed.
              </FieldDescription>
            )}
          </Field>
          {chosen && (
            <div className="grid gap-4 sm:grid-cols-[10rem_1fr]">
              <TextField
                id="mcp-header"
                required
                label="Header"
                value={f.header}
                error={errs.header}
                onChange={(header) => set({ header })}
              />
              <TextField
                id="mcp-template"
                required
                label="Value"
                value={f.template}
                error={errs.template}
                hint="{secret} is where the key goes."
                onChange={(template) => set({ template })}
              />
            </div>
          )}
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

/** What the server may ask the agent's user mid-call (MCP elicitation), passed on by Smith MCP. */
function UserInputFields({ f, set, error }: { f: ServerForm; set: (p: Partial<ServerForm>) => void; error?: string }) {
  return (
    <FieldSet>
      <FieldLegend>Questions to the user</FieldLegend>
      <FieldDescription>
        What the server may ask the agent's user during a call. Forms that ask for a password, token or key are always
        refused.
      </FieldDescription>
      <Item className="rounded-none border-0 border-b border-border px-0 py-3 last:border-b-0">
        <ItemContent>
          <ItemTitle>Forms</ItemTitle>
          <ItemDescription>Pick an option or fill in a field.</ItemDescription>
        </ItemContent>
        <ItemActions>
          <Switch label="Forms" checked={f.forms} onChange={(forms) => set({ forms })} />
        </ItemActions>
      </Item>
      <Item className="rounded-none border-0 border-b border-border px-0 py-3 last:border-b-0">
        <ItemContent>
          <ItemTitle>Links</ItemTitle>
          <ItemDescription>Open a page, such as a sign-in, on the hosts below only.</ItemDescription>
        </ItemContent>
        <ItemActions>
          <Switch label="Links" checked={f.links} onChange={(links) => set({ links })} />
        </ItemActions>
      </Item>
      {(f.links || f.linkHosts.trim()) && (
        <Field data-invalid={!!error || undefined}>
          <FieldLabel required={f.links} htmlFor="mcp-link-hosts">
            Link hosts
          </FieldLabel>
          <Textarea
            id="mcp-link-hosts"
            aria-required={f.links}
            className="mono"
            rows={3}
            placeholder={"auth.example.com\n*.example.com"}
            value={f.linkHosts}
            aria-invalid={!!error || undefined}
            onChange={(e) => set({ linkHosts: e.target.value })}
          />
          {error ? (
            <FieldError>{error}</FieldError>
          ) : (
            <FieldDescription>One per line. *.example.com covers every name under it.</FieldDescription>
          )}
        </Field>
      )}
      <Item className="rounded-none border-0 border-b border-border px-0 py-3 last:border-b-0">
        <ItemContent>
          <ItemTitle>Dynamic skills</ItemTitle>
          <ItemDescription>Serve skills whose files change without a digest the gateway can check.</ItemDescription>
        </ItemContent>
        <ItemActions>
          <Switch
            label="Dynamic skills"
            checked={f.dynamicSkills}
            onChange={(dynamicSkills) => set({ dynamicSkills })}
          />
        </ItemActions>
      </Item>
    </FieldSet>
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
          : probe.sign_in === "oauth"
            ? "It signs users in with OAuth."
            : `It asks for a key. Pick the secret that holds it${
                probe.registry?.header_hint ? ` (the MCP Registry says: ${probe.registry.header_hint})` : ""
              }.`}
      </AlertDescription>
    </Alert>
  );
}

function ConnectModal({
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
  const [start] = useState(() =>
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
  const [f, setF] = useState(start);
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
  /** A step is done when none of its own fields has a problem; with no names, when none of the form's has. */
  const passes =
    (...names: (keyof ReturnType<typeof formProblems>)[]) =>
    () => {
      const now = formProblems(f);
      const ok = names.length ? !names.some((k) => now[k]) : Object.keys(now).length === 0;
      setTried(!ok);
      return ok;
    };
  const submit = () => {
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
    <Modal wide onClose={onClose} label={title} unsaved={JSON.stringify(f) !== JSON.stringify(start)}>
      <FormSteps
        label={title}
        icon={
          entry && (
            <ServerLogo
              catalogKey={entry.catalog_key}
              name={entry.display_name}
              size={18}
              className="text-foreground"
            />
          )
        }
        header={
          <>
            <ModalTitle>{title}</ModalTitle>
            <ModalDescription>
              The gateway signs in and lists the server's tools first. It is saved only if that works.
            </ModalDescription>
            <DocsLink topic="mcp" />
          </>
        }
        submit={entry ? "Connect" : "Add server"}
        busy={busy}
        busyLabel="Checking…"
        error={
          failed && (
            <>
              <strong>Couldn't connect.</strong> {sentence(failed)}
            </>
          )
        }
        onSubmit={submit}
        steps={[
          {
            name: "Server",
            check: passes("displayName", "url", "slug"),
            body: (
              <>
                {probed && <ProbeFound probe={probed} />}
                {!entry && (
                  <Field>
                    <FieldLabel>Logo</FieldLabel>
                    <AvatarUpload
                      name={f.displayName.trim()}
                      src={f.icon}
                      shape="square"
                      hint="Your company's or the tool's logo, shown beside the server's name."
                      onChange={(icon) => set({ icon })}
                      onRemove={() => set({ icon: null })}
                    />
                  </Field>
                )}
                <TextField
                  id="mcp-name"
                  required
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
                      <a
                        href={entry.docs_url}
                        target="_blank"
                        rel="noreferrer"
                        className="inline-flex items-center gap-1"
                      >
                        {entry.display_name} documentation <ExternalLink className="size-3" aria-hidden />
                      </a>
                    </FieldDescription>
                  </Field>
                ) : (
                  <TextField
                    id="mcp-url"
                    required
                    label="Address"
                    placeholder="https://mcp.example.com/mcp"
                    value={f.url}
                    error={errs.url}
                    hint="The server's https address."
                    onChange={(url) => set({ url })}
                  />
                )}
                <Field data-invalid={!!errs.slug || undefined}>
                  <FieldLabel required htmlFor="mcp-slug">
                    Address on the gateway
                  </FieldLabel>
                  <InputGroup>
                    <InputGroupAddon>
                      <InputGroupText>/mcp/upstream/</InputGroupText>
                    </InputGroupAddon>
                    <InputGroupInput
                      aria-required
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
              </>
            ),
          },
          {
            name: "Sign-in",
            check: passes(),
            body: (
              <CredentialFields
                f={f}
                set={set}
                errs={errs}
                secrets={all}
                offered={offered}
                hint={entry?.credential_hint}
                choices={entry ? signInChoices(entry) : ALL_CHOICES}
              />
            ),
          },
          {
            name: "Access",
            body: (
              <>
                <GrantMaxField value={f.grantMax} onChange={(grantMax) => set({ grantMax })} />
                <FieldSet>
                  <FieldLegend variant="label">Default access</FieldLegend>
                  <FieldDescription>
                    What agents get on a reviewed tool when no exception covers it. You can change it later.
                  </FieldDescription>
                  <DefaultsGrid value={f.defaults} onChange={(defaults) => set({ defaults })} />
                </FieldSet>
              </>
            ),
          },
        ]}
      />
    </Modal>
  );
}

// ---------------------------------------------------------------------------------------------------------------
// The list

function ServerList({ say }: { say: (note: string) => void }) {
  const admin = managesServers();
  const [catalog, setCatalog] = useState<McpCatalogEntry[]>([]);
  const [servers, setServers] = useState<McpServer[]>([]);
  const [toolCount, setToolCount] = useState<Record<string, { all: number; review: number; at: Tab }>>({});
  const [loaded, setLoaded] = useState(false);
  const [failed, setFailed] = useState("");
  const [connecting, setConnecting] = useState<McpCatalogEntry | null | undefined>(undefined);
  const [browsing, setBrowsing] = useState(false);
  const [fromRegistry, setFromRegistry] = useState<McpRegistryServer | null>(null);
  const [probed, setProbed] = useState<McpProbe | null>(null);
  const searchRegistry = useCallback((q: string, cursor?: string) => call((r) => r.listMcpRegistry(q, cursor)), []);
  const probe = useCallback((url: string) => call((r) => r.probeMcpServer(url)), []);
  const [secs] = useSecrets();
  const [q, setQ] = useState("");
  const [filters, setFilters] = useState<FilterValue>({});

  useEffect(() => {
    Promise.all([call((r) => r.listMcpCatalog()).catch(() => []), call((r) => r.listMcpServers())]).then(
      ([c, s]) => {
        setCatalog(c);
        setServers(s);
        setLoaded(true);
        // Tool counts are a nicety: one read per server, and a failed one shows a dash.
        for (const x of s)
          call((r) => r.listMcpServerTools(x.id)).then(
            (t) => {
              const plain = t.filter((y) => !isSkill(y));
              // The count links to the tab that holds what waits: the Skills tab when only skills do.
              const at: Tab = toolsToReview(plain) > 0 ? "tools" : "skills";
              setToolCount((m) => ({ ...m, [x.id]: { all: plain.length, review: toolsToReview(t), at } }));
            },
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
  const words = q.trim().toLowerCase();
  const shown = servers.filter(
    (s) =>
      (!words || s.display_name.toLowerCase().includes(words)) &&
      (!filters["status"]?.length || filters["status"].includes(STATUS[s.status][0])) &&
      (!filters["on"]?.length || filters["on"].includes(s.enabled ? "On" : "Off")),
  );

  return (
    <section>
      <Head
        title="MCP servers"
        tools={
          // A search and the filters on the left of the row, the way to add a server on its right. Always a node, so
          // the header keeps one layout (and its button) while the list loads.
          <>
            {servers.length > 0 && (
              <FilterBar
                collapsed
                defaultValue={filters}
                onChange={setFilters}
                filters={[
                  { key: "status", label: "Status", options: [...new Set(servers.map((s) => STATUS[s.status][0]))] },
                  { key: "on", label: "On or off", options: ["On", "Off"] },
                ]}
              >
                <InputGroup className="h-8 w-full sm:w-64">
                  <InputGroupAddon>
                    <Icon name="search" />
                  </InputGroupAddon>
                  <InputGroupInput
                    type="search"
                    aria-label="Search MCP servers"
                    placeholder="Server name"
                    value={q}
                    onChange={(e) => setQ(e.target.value)}
                  />
                </InputGroup>
              </FilterBar>
            )}
          </>
        }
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
        <ConnectModal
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
            say(`Connected ${s.display_name}. ${defaultsSummary(s.default_access)}`);
            location.hash = `${BASE}/${s.id}/rules`;
          }}
        />
      )}
      {!loaded ? (
        <Loader />
      ) : servers.length === 0 ? (
        <Empty icon="s_terminal">
          No MCP servers yet. {admin ? "Add one from Smith MCP, or by its address." : "Owners and admins add them."}
        </Empty>
      ) : shown.length === 0 ? (
        <Empty icon="search">No server matches. Clear the search or the filters to see every server.</Empty>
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
              {shown.map((s) => (
                <TableRow key={s.id}>
                  <TableCell>
                    <a href={`${BASE}/${s.id}`} className="strong flex min-w-0 items-center gap-2">
                      <ServerLogo catalogKey={s.catalog_key} icon={s.icon} name={s.display_name} />
                      {s.display_name}
                    </a>
                  </TableCell>
                  <TableCell>
                    <StatusPill server={s} />
                  </TableCell>
                  <TableCell className="small text-muted-foreground">
                    {s.auth === "none" ? (
                      "None"
                    ) : s.auth === "oauth" ? (
                      s.my_sign_in === "connected" ? (
                        "Your account"
                      ) : s.my_sign_in === "no_access" ? (
                        "No access"
                      ) : (
                        <a href={`${BASE}/${s.id}/accounts`}>
                          <Pill tone="warning">{s.my_sign_in === "needs_sign_in" ? "Sign in again" : "Sign in"}</Pill>
                        </a>
                      )
                    ) : s.credential_hidden ? (
                      "Set by an admin"
                    ) : s.secret_id ? (
                      <span className="mono">{secretName(s.secret_id)}</span>
                    ) : (
                      <Pill tone="danger">Secret deleted</Pill>
                    )}
                  </TableCell>
                  <TableCell className="num whitespace-nowrap">
                    <span className="mono">{toolCount[s.id]?.all ?? "—"}</span>
                    {setsRules() && !!toolCount[s.id]?.review && (
                      <a href={`${BASE}/${s.id}/${toolCount[s.id]!.at}`} className="ml-2">
                        <Pill tone="warning">{toolCount[s.id]!.review} to review</Pill>
                      </a>
                    )}
                  </TableCell>
                  <TableCell>
                    <Switch
                      label={`${s.display_name} on`}
                      checked={s.enabled}
                      disabled={!setsRules()}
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
  ["skills", "Skills"],
  ["accounts", "Accounts"],
  ["rules", "Access rules"],
  ["check", "Check access"],
  ["settings", "Settings"],
] as const;
type Tab = (typeof TABS)[number][0];

/** What the Tools and Skills tabs say: a skill is reviewed like a tool, but read only and never held. */
const KINDS = {
  tool: {
    title: "Tools",
    column: "Tool",
    one: "tool",
    empty: "No tools seen yet. They appear the first time an agent lists this server's tools through the gateway.",
    held: "Changed, calls held",
    running: "Changed, calls running",
  },
  skill: {
    title: "Skills",
    column: "Skill",
    one: "skill",
    empty:
      "No skills seen yet. They appear the first time an agent lists this server's skills through the gateway. A skill is instructions and files an agent reads, so a rule allows or hides it by the name skill.<name>.",
    held: "New version, hidden",
    running: "New version, hidden",
  },
} as const;

function ToolsTab({
  server,
  tools,
  setTools,
  say,
  kind = "tool",
}: {
  server: McpServer;
  tools: McpServerTool[];
  setTools: (f: (t: McpServerTool[]) => McpServerTool[]) => void;
  say: (note: string) => void;
  kind?: keyof typeof KINDS;
}) {
  const admin = setsRules();
  const words = KINDS[kind];
  const notices = kind === "skill" ? skillNotices(tools, admin) : toolNotices(tools, admin, server.when_tool_changes);
  const review = (t: McpServerTool, risk: McpToolRisk) =>
    call((r) => r.reviewMcpTool(server.id, t.name, risk)).then(
      (next) => {
        setTools((l) => l.map((x) => (x.name === t.name ? next : x)));
        say(
          risk === "unreviewed"
            ? `${skillName(t)} is back to not reviewed`
            : `${skillName(t)} is now a ${operationLabel(risk).toLowerCase()} ${kind}`,
        );
      },
      (e: Error) => warn(e.message),
    );
  return (
    <>
      <Head title={words.title} />
      {/* One notice for everything waiting on a review, its reasons as lines, rather than a stack of boxes. */}
      {notices.length > 0 && (
        <Alert className="mb-4">
          <AlertTitle>
            {plural(tools.filter((t) => t.risk === "unreviewed" || changedSinceReview(t)).length, words.one)} to review
          </AlertTitle>
          <AlertDescription>
            <ul className="m-0 grid list-disc gap-1 pl-4">
              {notices.map((n) => (
                <li key={n}>{n}</li>
              ))}
            </ul>
          </AlertDescription>
        </Alert>
      )}
      {tools.length === 0 ? (
        <Empty icon="s_terminal">{words.empty}</Empty>
      ) : (
        <div className="table-wrap">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>{words.column}</TableHead>
                <TableHead>Operation</TableHead>
                <TableHead>Reviewed</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {toolsInReviewOrder(tools).map((t) => {
                const operation = operationOf(t);
                const above = hintsAbove(t);
                return (
                  <TableRow
                    key={t.name}
                    data-unreviewed={t.risk === "unreviewed" || undefined}
                    className={t.risk === "unreviewed" ? "bg-muted/50" : undefined}
                  >
                    <TableCell>
                      <span className="grid gap-0.5">
                        <span className="mono strong">{skillName(t)}</span>
                        {t.title && <span className="text-xs text-muted-foreground">{t.title}</span>}
                        {/* The server's own words about the tool: shown as plain text, never as markup. */}
                        {changedSinceReview(t) && (
                          <span>
                            <Pill tone="warning" title={`Changed ${ago(secs(lastChange(t)!))}`}>
                              {holdsChanges(server.when_tool_changes, t) ? words.held : words.running}
                            </Pill>
                          </span>
                        )}
                        {t.description && !changesSinceReview(t).includes("description") && (
                          <ClampedText className="max-w-prose text-xs text-muted-foreground">
                            {t.description}
                          </ClampedText>
                        )}
                        <ToolChange tool={t} />
                      </span>
                    </TableCell>
                    <TableCell>
                      {admin ? (
                        <Dropdown
                          aria-label={`Operation of ${skillName(t)}`}
                          placeholder="Not set"
                          value={operation ?? ""}
                          onChange={(v) => void review(t, v as McpToolRisk)}
                        >
                          {OPERATIONS.map((o) => (
                            <Option key={o.id} value={o.id}>
                              {o.label}
                            </Option>
                          ))}
                          {t.risk !== "unreviewed" && <Option value="unreviewed">Clear review</Option>}
                        </Dropdown>
                      ) : operation ? (
                        <OperationBadge operation={operation} />
                      ) : (
                        <span className="text-muted-foreground">Not set</span>
                      )}
                    </TableCell>
                    <TableCell className="small text-muted-foreground">
                      {t.risk === "unreviewed" ? (
                        <span className="flex flex-wrap items-center gap-2">
                          <Pill tone="warning">Not reviewed</Pill>
                          {admin && operation && (
                            <Button
                              size="sm"
                              variant="outline"
                              aria-label={`Confirm ${skillName(t)} as ${operationLabel(operation)}`}
                              onClick={() => void review(t, operation)}
                            >
                              Confirm
                            </Button>
                          )}
                        </span>
                      ) : (
                        <span className="grid justify-items-start gap-1">
                          {t.reviewed_at ? `${personName(t.reviewed_by)}, ${ago(secs(t.reviewed_at))}` : "—"}
                          {admin && changedSinceReview(t) && (
                            <Button
                              size="sm"
                              variant="outline"
                              aria-label={`Confirm ${skillName(t)} as ${operationLabel(t.risk)}`}
                              onClick={() => void review(t, t.risk)}
                            >
                              Confirm
                            </Button>
                          )}
                          {above && (
                            <Pill
                              tone="warning"
                              title="The server's own hints are more dangerous than the reviewed operation"
                            >
                              Server says {operationLabel(above)}
                            </Pill>
                          )}
                        </span>
                      )}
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

/** What the server changed on a tool since its review, old next to new. The server's words, so plain text only. */
function ToolChange({ tool: t }: { tool: McpServerTool }) {
  const changes = changesSinceReview(t);
  if (changes.length === 0) return null;
  const line = (label: string, text: ReactNode) => (
    <span className="grid gap-0.5">
      <span className="text-xs font-medium text-muted-foreground">{label}</span>
      {text}
    </span>
  );
  const quiet = (text: string) => <span className="text-xs text-muted-foreground">{text}</span>;
  const words = (text: string | null, none: string) =>
    text == null ? quiet(none) : <ClampedText className="max-w-prose text-xs">{text}</ClampedText>;
  return (
    <span
      className="mt-1 grid max-w-prose gap-2 rounded-md border border-border bg-background p-2"
      data-slot="tool-change"
    >
      {changes.includes("description") && (
        <>
          {/* An unknown old text (recorded before the console kept it) is not an empty one. */}
          {line("Description before", words(t.previous_description, "Not recorded"))}
          {line("Description now", words(t.description, "No description"))}
        </>
      )}
      {changes.includes("schema") &&
        line(
          "Schema",
          t.schema_changes.length === 0 ? (
            quiet("Changed in a way that may refuse calls")
          ) : (
            <ul className="m-0 grid list-none gap-0.5 p-0">
              {t.schema_changes.map((c) => (
                <li key={c} className="mono text-xs [overflow-wrap:anywhere]">
                  {c}
                </li>
              ))}
            </ul>
          ),
        )}
      {changes.includes("hints") && (
        <>
          {line("Hints before", words(hintsText(t.previous_read_only_hint, t.previous_destructive_hint), ""))}
          {line("Hints now", words(hintsText(t.read_only_hint, t.destructive_hint), ""))}
        </>
      )}
    </span>
  );
}

/** Whether the named agent works for a person (so an exception on it only narrows what the person gets). */
const agentIsPersons = (name: string) => {
  const a = agents.find((x) => x.name === name);
  return !!a?.profile && (a.profile.type !== "agent_identity" || !!a.profile.person);
};

/** The add-rule panel. Non-admins see the rules they may add: for a project, or narrowing an agent. */
function RuleModal({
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
  const admin = setsRules();
  const groupsLocked = useLocked("groups");
  const approvalLocked = useLocked("mcpRequests");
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
  const previewable = Object.keys(ruleProblems(f)).length === 0;
  const { preview, failed: previewFailed } = usePreview(
    server.id,
    admin && previewable && !groupForm ? { add_rule: newRuleBody(f, subjectId) } : null,
  );

  const pickKind = (subjectKind: SubjectKind) => {
    setPlanLocked(false);
    set({
      subjectKind,
      subjectId: "",
      ...(!admin && subjectKind === "agent" && f.effect === "allow" ? { effect: "deny" as Effect } : {}),
    });
  };
  const passes =
    (...names: (keyof ReturnType<typeof ruleProblems>)[]) =>
    () => {
      const now = ruleProblems(f);
      const ok = !names.some((k) => now[k]);
      setTried(!ok);
      return ok;
    };
  const submit = () => {
    setBusy(true);
    setFailed("");
    call((r) => r.createMcpRule(server.id, newRuleBody(f, subjectId))).then(
      (rule) => {
        setBusy(false);
        onDone(rule);
      },
      (err: Error) => {
        setBusy(false);
        // A group rule locks its own field; any other plan refusal (Needs approval) says why in the form.
        if (problemOf(err) === PLAN_FEATURE && f.subjectKind === "group") setPlanLocked(true);
        else setFailed(err.message);
      },
    );
  };

  const header = (
    <>
      <ModalTitle>Add an exception</ModalTitle>
      <ModalDescription>
        Give some agents something other than the default access to {server.display_name}'s tools. The most specific
        exception decides, and it keeps its answer when the defaults change.
      </ModalDescription>
      <DocsLink topic="mcp" />
    </>
  );
  const subject = (
    <Field data-invalid={!!errs.subject || undefined}>
      <FieldLabel required htmlFor="rule-subject-kind">
        For
      </FieldLabel>
      <Dropdown aria-required id="rule-subject-kind" value={f.subjectKind} onChange={(v) => pickKind(v as SubjectKind)}>
        {kinds.map((k) => (
          <Option key={k.id} value={k.id}>
            {k.label}
            {k.id === "group" && <GateBadge feature="groups" />}
          </Option>
        ))}
      </Dropdown>
      {f.subjectKind !== "group" && (
        <SubjectDropdown kind={f.subjectKind} value={f.subjectId} onChange={(subjectId) => set({ subjectId })} />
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
            For your project's agents, at most: {grantMaxLabel(server.project_grant_max).toLowerCase()}.
          </FieldDescription>
        )
      )}
    </Field>
  );

  return (
    <Modal wide onClose={onClose} label="Add an exception">
      {groupForm && GroupRule ? (
        // The group form submits itself, and a form may not hold another.
        <div className="contents" role="group" aria-label="Add an exception">
          <ModalHeader>{header}</ModalHeader>
          <ModalBody className="grid grid-cols-[minmax(0,1fr)] content-start gap-6 pb-2">
            {subject}
            <GroupRule serverId={server.id} onAdded={onDone} />
          </ModalBody>
          <ModalFooter>
            <ModalClose asChild>
              <Button variant="outline" type="button">
                Cancel
              </Button>
            </ModalClose>
          </ModalFooter>
        </div>
      ) : (
        <FormSteps
          label="Add an exception"
          header={header}
          submit="Add exception"
          busy={busy}
          disabled={groupBlocked}
          error={failed}
          onSubmit={submit}
          steps={
            groupBlocked
              ? [
                  {
                    name: "Scope",
                    body: (
                      <>
                        {subject}
                        <Locked feature="groups" size="compact" />
                      </>
                    ),
                  },
                ]
              : [
                  {
                    name: "Scope",
                    check: passes("subject", "tools"),
                    body: (
                      <>
                        {subject}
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
                            <ToggleGroupItem value="risk">By kind</ToggleGroupItem>
                            <ToggleGroupItem value="named">Specific tools</ToggleGroupItem>
                            <ToggleGroupItem value="all">All tools</ToggleGroupItem>
                          </ToggleGroup>
                          {f.tools === "risk" && (
                            <Field>
                              <Dropdown
                                aria-label="Kind of tools"
                                value={f.riskMax}
                                onChange={(v) => set({ riskMax: v as RuleRisk })}
                              >
                                {KIND_CHOICES.map((r) => (
                                  <Option key={r.id} value={r.id}>
                                    {r.label}
                                  </Option>
                                ))}
                              </Dropdown>
                              <FieldDescription>
                                A tool's kind starts from the server's own read-only and destructive hints, and a
                                reviewer confirms it. Tools nobody reviewed are never covered.
                              </FieldDescription>
                            </Field>
                          )}
                          {f.tools === "named" &&
                            (tools.length === 0 ? (
                              <FieldDescription>
                                No tools seen yet: they appear once an agent lists them.
                              </FieldDescription>
                            ) : (
                              <Field data-invalid={!!errs.tools || undefined}>
                                <ul
                                  className="grid max-h-60 gap-2 overflow-auto rounded-md border p-3"
                                  aria-label="Tools"
                                >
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
                            <FieldDescription>
                              Every tool, reviewed or not, and any the server adds later.
                            </FieldDescription>
                          )}
                        </FieldSet>
                      </>
                    ),
                  },
                  {
                    name: "Effect",
                    check: passes("expires"),
                    body: (
                      <>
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
                              <ToggleGroupItem key={e.id} value={e.id} disabled={e.id === "approve" && approvalLocked}>
                                {e.label}
                                {e.id === "approve" && <GateBadge feature="mcpRequests" />}
                              </ToggleGroupItem>
                            ))}
                          </ToggleGroup>
                          <FieldDescription>{EFFECTS.find((e) => e.id === f.effect)?.about}</FieldDescription>
                          {admin && f.effect === "deny" && (
                            <Field orientation="horizontal">
                              <Checkbox
                                id="rule-guardrail"
                                checked={f.guardrail}
                                onCheckedChange={(c) => set({ guardrail: c === true })}
                              />
                              <FieldLabel htmlFor="rule-guardrail" className="font-normal">
                                Always deny, even where a more specific exception allows
                              </FieldLabel>
                            </Field>
                          )}
                          {admin && f.effect === "deny" && !f.guardrail && (
                            <FieldDescription>
                              A more specific exception, for a user or an agent, can still allow some of these tools.
                            </FieldDescription>
                          )}
                        </FieldSet>
                        <DatePicker
                          label="Expires"
                          value={f.expires}
                          min={tomorrow}
                          presets={[7, 30, 90]}
                          error={errs.expires}
                          help="Leave empty to keep it until someone deletes it."
                          onChange={(expires) => set({ expires })}
                        />
                        <TextField
                          id="rule-reason"
                          label="Reason"
                          mono={false}
                          value={f.reason}
                          placeholder="Why this rule exists"
                          onChange={(reason) => set({ reason })}
                        />
                      </>
                    ),
                  },
                  ...(admin
                    ? [
                        {
                          name: "Review",
                          body: (
                            <PreviewPanel
                              preview={preview}
                              failed={previewFailed}
                              empty={
                                f.subjectKind === "agent" && f.effect === "allow" && agentIsPersons(f.subjectId)
                                  ? "This changes nothing: an exception for one user's agent can only narrow what its user gets. Make it for the user instead."
                                  : "This changes nothing today: agents already get the same."
                              }
                            />
                          ),
                        },
                      ]
                    : []),
                ]
          }
        />
      )}
    </Modal>
  );
}

/** What a change would do, worked out by the control plane a moment after the form settles. Null for no change. */
function usePreview(serverId: string, change: McpAccessPreviewRequest | null) {
  const [preview, setPreview] = useState<McpAccessPreview | null>(null);
  const [failed, setFailed] = useState("");
  const key = change ? JSON.stringify(change) : "";
  useEffect(() => {
    setPreview(null);
    setFailed("");
    if (!key) return;
    let live = true;
    const t = setTimeout(() => {
      call((r) => r.previewMcpAccess(serverId, JSON.parse(key) as McpAccessPreviewRequest)).then(
        (p) => live && setPreview(p),
        (e: Error) => live && setFailed(e.message),
      );
    }, 250);
    return () => {
      live = false;
      clearTimeout(t);
    };
  }, [serverId, key]);
  return { preview, failed };
}

/** The preview, in a sentence and the first few answers that move. */
function PreviewPanel({
  preview,
  failed,
  empty,
}: {
  preview: McpAccessPreview | null;
  failed: string;
  /** What to say when nothing moves, if a plain "no change" would mislead. */
  empty?: string;
}) {
  const shown = preview?.changes.slice(0, 6) ?? [];
  return (
    <section
      aria-label="What changes"
      aria-live="polite"
      className="grid gap-2 rounded-lg border bg-muted/40 p-3 text-sm"
    >
      <div className="font-medium">What changes</div>
      {failed ? (
        <p className="m-0 text-muted-foreground">{failed}</p>
      ) : !preview ? (
        <p className="m-0 flex items-center gap-2 text-muted-foreground">
          <Spinner /> Checking every agent…
        </p>
      ) : (
        <>
          <p className="m-0">{preview.changes.length === 0 && empty ? empty : previewSummary(preview)}</p>
          {shown.length > 0 && (
            <ul className="m-0 grid max-h-32 list-none gap-1 overflow-y-auto p-0">
              {shown.map((c) => (
                <li key={`${c.agent_id}:${c.tool}`} className="flex flex-wrap items-center gap-2">
                  <span>{c.agent_name}</span>
                  <span className="mono text-xs text-muted-foreground">{c.tool}</span>
                  <span className="ml-auto flex items-center gap-1.5">
                    <DecisionBadge decision={c.before} />
                    <Icon name="arrow" />
                    <DecisionBadge decision={c.after} />
                  </span>
                </li>
              ))}
            </ul>
          )}
          {preview.changes.length > shown.length && (
            <p className="m-0 text-muted-foreground">And {preview.changes.length - shown.length} more.</p>
          )}
        </>
      )}
    </section>
  );
}

function DecisionBadge({ decision }: { decision: McpAccessCheck["tools"][number]["decision"] }) {
  return (
    <Badge variant={decision === "hide" ? "outline" : decision === "approve" ? "secondary" : "default"}>
      {decisionLabel(decision)}
    </Badge>
  );
}

function DefaultBadge({ effect }: { effect: McpDefaultEffect }) {
  return (
    <Badge variant={effect === "hide" ? "outline" : effect === "approve" ? "secondary" : "default"}>
      {defaultEffectLabel(effect)}
    </Badge>
  );
}

/** The defaults as a small grid: kinds of agent down, tool risks across. */
function DefaultsGrid({
  value,
  onChange,
  flush,
}: {
  value: McpDefaultAccess;
  onChange?: (v: McpDefaultAccess) => void;
  /** Inside a card: no box of its own, a line above, and the first and last columns in line with the card's text. */
  flush?: boolean;
}) {
  const approvalLocked = useLocked("mcpRequests");
  return (
    <div
      className={
        flush
          ? "overflow-x-auto border-t border-border [&_[data-slot=table-container]]:rounded-none [&_[data-slot=table-container]]:border-0 [&_td:first-child]:pl-4 [&_td:last-child]:pr-4 [&_th:first-child]:pl-4 [&_th:last-child]:pr-4 [&_tr:last-child_td]:border-b-0"
          : "table-wrap"
      }
    >
      <Table aria-label="Default access">
        <TableHeader>
          <TableRow>
            <TableHead>Agents</TableHead>
            {REVIEWED_RISKS.map((r) => (
              <TableHead key={r.id}>{r.label}</TableHead>
            ))}
          </TableRow>
        </TableHeader>
        <TableBody>
          {CALLER_KINDS.map((k) => (
            <TableRow key={k.id}>
              <TableCell>
                <div className="font-medium">{k.label}</div>
                {!onChange && <div className="small text-muted-foreground">{k.about}</div>}
              </TableCell>
              {REVIEWED_RISKS.map((r) => (
                <TableCell key={r.id}>
                  {onChange ? (
                    <Dropdown
                      aria-label={`${k.label}, ${r.label.toLowerCase()}`}
                      value={value[k.id][r.id]}
                      onChange={(e) =>
                        onChange({ ...value, [k.id]: { ...value[k.id], [r.id]: e as McpDefaultEffect } })
                      }
                    >
                      {DEFAULT_EFFECTS.map((d) => (
                        // A plan without approvals keeps the choice in view, but it cannot be picked and refused later.
                        <Option key={d.id} value={d.id} disabled={d.id === "approve" && approvalLocked}>
                          {d.label}
                          {d.id === "approve" && <GateBadge feature="mcpRequests" />}
                        </Option>
                      ))}
                    </Dropdown>
                  ) : (
                    <DefaultBadge effect={value[k.id][r.id]} />
                  )}
                </TableCell>
              ))}
            </TableRow>
          ))}
        </TableBody>
      </Table>
    </div>
  );
}

/** Change the defaults: a centered form that shows, before saving, which agents gain or lose which tools. */
function DefaultsModal({
  server,
  onDone,
  onClose,
}: {
  server: McpServer;
  onDone: (s: McpServer) => void;
  onClose: () => void;
}) {
  const [value, setValue] = useState<McpDefaultAccess>(server.default_access);
  const [busy, setBusy] = useState(false);
  const [failed, setFailed] = useState("");
  const changed = !sameDefaults(value, server.default_access);
  const { preview, failed: previewFailed } = usePreview(server.id, changed ? { default_access: value } : null);
  const save = (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setFailed("");
    call((r) => r.updateMcpServer(server.id, { default_access: value })).then(
      (s) => {
        setBusy(false);
        onDone(s);
      },
      (err: Error) => {
        setBusy(false);
        setFailed(problemOf(err) === PLAN_FEATURE ? "Needs approval is part of the Enterprise plan." : err.message);
      },
    );
  };
  return (
    <Modal wide onClose={onClose} label="Default access">
      <form className="contents" onSubmit={save} aria-label="Default access" noValidate>
        <ModalHeader>
          <ModalTitle>Default access</ModalTitle>
          <ModalDescription>
            What agents get on a reviewed tool of {server.display_name} that no exception covers. Exceptions keep their
            answer whatever you pick here.
          </ModalDescription>
        </ModalHeader>
        <ModalBody className="grid content-start gap-4">
          <DefaultsGrid value={value} onChange={setValue} />
          <p className="small m-0 text-muted-foreground">
            Tools nobody reviewed stay hidden until someone reviews them, whatever the defaults say.
          </p>
          {changed && <PreviewPanel preview={preview} failed={previewFailed} />}
          {failed && (
            <Alert variant="destructive">
              <AlertDescription>{failed}</AlertDescription>
            </Alert>
          )}
        </ModalBody>
        <ModalFooter>
          <Button variant="outline" type="button" onClick={onClose}>
            Cancel
          </Button>
          <Button type="submit" disabled={busy || !changed}>
            Save defaults
          </Button>
        </ModalFooter>
      </form>
    </Modal>
  );
}

function RulesTab({
  server,
  setServer,
  tools,
  rules,
  setRules,
  say,
}: {
  server: McpServer;
  setServer: (s: McpServer) => void;
  tools: McpServerTool[];
  rules: McpRule[];
  setRules: (f: (r: McpRule[]) => McpRule[]) => void;
  say: (note: string) => void;
}) {
  const admin = setsRules();
  const [adding, setAdding] = useState(false);
  const [editingDefaults, setEditingDefaults] = useState(false);
  const [removing, setRemoving] = useState<McpRule | null>(null);
  // Which exceptions change nothing today: worth a look, never removed by themselves. Owners and admins only.
  const [idle, setIdle] = useState<string[]>([]);
  const ruleKey = rules.map((r) => r.id).join(",");
  const defaultsKey = JSON.stringify(server.default_access);
  useEffect(() => {
    if (!admin || !ruleKey) {
      setIdle([]);
      return;
    }
    let live = true;
    call((r) => r.previewMcpAccess(server.id, {})).then(
      (p) => live && setIdle(p.unchanged_by ?? []),
      () => live && setIdle([]),
    );
    return () => {
      live = false;
    };
  }, [admin, server.id, ruleKey, defaultsKey]);
  const remove = (r: McpRule) =>
    call((x) => x.deleteMcpRule(server.id, r.id)).then(
      () => {
        setRules((l) => l.filter((x) => x.id !== r.id));
        say("Exception deleted. The gateway applies it within seconds.");
      },
      (e: Error) => {
        warn(e.message);
        throw e;
      },
    );
  const sorted = rulesBySubject(rules).flatMap((g) => g.rules);
  return (
    <>
      <Head title="Access rules" />
      <Card className="mb-8 overflow-hidden pb-0">
        <CardHeader>
          <CardTitle>Default access</CardTitle>
          <CardDescription>
            For any reviewed tool no exception covers. Changing it never changes an exception.
          </CardDescription>
          {admin && (
            <CardAction>
              <Button type="button" variant="outline" size="sm" onClick={() => setEditingDefaults(true)}>
                Change defaults
              </Button>
            </CardAction>
          )}
        </CardHeader>
        {/* The grid runs to the card's edges under its header, not as a second bordered box inside the card. */}
        <CardContent className="px-0 pb-0">
          <DefaultsGrid flush value={server.default_access} />
        </CardContent>
      </Card>
      {editingDefaults && (
        <DefaultsModal
          server={server}
          onClose={() => setEditingDefaults(false)}
          onDone={(s) => {
            setEditingDefaults(false);
            setServer(s);
            say(`Defaults saved. ${defaultsSummary(s.default_access)}`);
          }}
        />
      )}
      <SectionHead>
        <h2>Exceptions</h2>
        <span className="n">{rules.length}</span>
        <Button type="button" size="sm" className="ml-auto" onClick={() => setAdding(true)}>
          <Icon name="plus" />
          Add an exception
        </Button>
      </SectionHead>
      {adding && (
        <RuleModal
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
        title="Delete this exception?"
        confirmLabel="Delete"
      >
        {removing ? `${ruleLabel(removing)}, for ${subjectInText(removing, subjectName)}.` : ""} Those agents go back to
        the default access within seconds, unless another exception covers them.
      </ConfirmDialog>
      {rules.length === 0 ? (
        <Empty icon="shield">No exceptions. Every agent follows the default access.</Empty>
      ) : (
        <div className="table-wrap">
          <Table aria-label="Exceptions">
            <TableHeader>
              <TableRow>
                <TableHead>For</TableHead>
                <TableHead>Access</TableHead>
                <TableHead>Tools</TableHead>
                <TableHead>Until</TableHead>
                <TableHead>Why</TableHead>
                <TableHead>
                  <span className="sr-only">Actions</span>
                </TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {sorted.map((r) => (
                <TableRow key={r.id}>
                  <TableCell className="font-medium">
                    {subjectLabel({ subject_kind: r.subject_kind, subject_id: r.subject_id }, subjectName)}
                  </TableCell>
                  <TableCell>
                    <span className="flex flex-wrap items-center gap-1.5">
                      <EffectBadge effect={r.effect} />
                      {r.effect === "deny" && r.guardrail && (
                        <Pill tone="danger" title="Wins over every other rule">
                          Always
                        </Pill>
                      )}
                      {/* A guardrail that changes nothing today still guards against a later change to the defaults. */}
                      {idle.includes(r.id) && !(r.effect === "deny" && r.guardrail) && (
                        <Pill title="Agents get the same without it: the defaults or a broader exception already give it">
                          Changes nothing
                        </Pill>
                      )}
                    </span>
                  </TableCell>
                  <TableCell>{toolsLabel(r)}</TableCell>
                  <TableCell className="whitespace-nowrap">
                    {expired(r) ? (
                      <Pill tone="danger">Expired</Pill>
                    ) : r.expires_at ? (
                      pickedDate(r.expires_at)
                    ) : (
                      <span className="text-muted-foreground">No end</span>
                    )}
                  </TableCell>
                  <TableCell>
                    <div>{r.reason ?? <span className="text-muted-foreground">No reason given</span>}</div>
                    <div className="small text-muted-foreground">
                      {personName(r.created_by)}, {ago(secs(r.created_at))}
                    </div>
                  </TableCell>
                  <TableCell className="w-10 text-right">
                    <RowActions
                      name={ruleLabel(r)}
                      actions={[{ label: "Delete", danger: true, run: () => setRemoving(r) }]}
                    />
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

function CheckTab({ server, rules }: { server: McpServer; rules: McpRule[] }) {
  const [agent, setAgent] = useState(agents[0]?.name ?? "");
  const [result, setResult] = useState<McpAccessCheck | null>(null);
  const [busy, setBusy] = useState(false);
  const [failed, setFailed] = useState("");
  // A read with nothing to confirm: the answer comes as soon as an agent is picked, the first one on arrival.
  useEffect(() => {
    if (!agent) return;
    let on = true;
    setBusy(true);
    setFailed("");
    call((r) => r.checkMcpAccess(server.id, subjectId("agent", agent))).then(
      (c) => {
        if (!on) return;
        setBusy(false);
        setResult(c);
      },
      (e: Error & { status?: number }) => {
        if (!on) return;
        setBusy(false);
        setResult(null);
        setFailed(
          e.status === 404
            ? "You can check your own agents and the agents of your projects. Ask an owner or admin to check this one."
            : e.message,
        );
      },
    );
    return () => {
      on = false;
    };
  }, [server.id, agent, rules]);
  const decidedBy = ({ rule_id, reason, held_for_change }: McpAccessCheck["tools"][number]) => {
    if (held_for_change) return "It changed since its review.";
    const r = rule_id ? rules.find((x) => x.id === rule_id) : undefined;
    if (r) return `${ruleLabel(r)}, for ${subjectInText(r, subjectName)}`;
    return reasonLabel(reason) || "—";
  };
  return (
    <>
      <Head title="Check access" />
      {agents.length === 0 ? (
        <Empty icon="s_claude">No agents yet. Connect one under Agents first.</Empty>
      ) : (
        <div className="mb-4 flex flex-wrap items-center gap-2">
          <label htmlFor="check-agent" className="text-[13px] text-muted-foreground">
            What does
          </label>
          <Dropdown
            id="check-agent"
            className="w-60"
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
          <span className="text-[13px] text-muted-foreground">get on {server.display_name}?</span>
          {busy && <Spinner />}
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
                      <TableCell className="small text-muted-foreground">{decidedBy(t)}</TableCell>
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
  // What the directory says about a server that came from it: whether it also works without a key.
  const [entry, setEntry] = useState<McpCatalogEntry>();
  useEffect(() => {
    if (!server.catalog_key) return;
    call((r) => r.listMcpCatalog()).then(
      (c) => setEntry(c.find((e) => e.catalog_key === server.catalog_key)),
      () => undefined,
    );
  }, [server.catalog_key]);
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
      <Head title="Settings" />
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
      <ToolChangesCard
        server={server}
        subjectId={subjectId}
        subjectName={subjectName}
        say={say}
        save={(when_tool_changes) => call((r) => r.updateMcpServer(server.id, { when_tool_changes })).then(setServer)}
      />
      {/* The form in one card, the same surface as the switch above it, so no field floats on the page. */}
      <Card variant="panel" className="max-w-2xl p-6">
        <form className="grid gap-6" onSubmit={save} aria-label="Server settings" noValidate>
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
                hint="Shown beside the server's name. PNG, JPEG or WebP; saved as soon as you pick it."
                busy={logoBusy}
                error={logoFailed || undefined}
                onChange={putLogo}
                onRemove={() => putLogo(null)}
              />
            </Field>
          )}
          <TextField
            id="mcp-name"
            required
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
              required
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
            choices={server.catalog_key ? (entry ? signInChoices(entry) : [server.auth]) : ALL_CHOICES}
            hint={entry?.credential_hint}
          />
          {f.auth === "secret_header" && (
            <FieldDescription className="-mt-4">
              {f.secretVersion
                ? `Always uses version ${f.secretVersion} of the secret.`
                : "Always uses the newest version of the secret."}
            </FieldDescription>
          )}
          <GrantMaxField value={f.grantMax} onChange={(grantMax) => set({ grantMax })} />
          <UserInputFields f={f} set={set} error={errs.linkHosts} />
          {failed && (
            <Alert variant="destructive">
              <AlertDescription>{failed}</AlertDescription>
            </Alert>
          )}
          {/* Undo, then Save at the right end: the same order as every form's footer. */}
          <div className="-mx-6 -mb-6 flex justify-end gap-2 border-t border-border px-6 py-4">
            <Button type="button" variant="outline" disabled={!changed} onClick={() => setF(formFromServer(server))}>
              Undo
            </Button>
            <Button type="submit" disabled={busy || !changed}>
              Save changes
            </Button>
          </div>
        </form>
      </Card>
      {Steward && <Steward serverId={server.id} />}
      <Card variant="panel" className="mt-6 max-w-2xl items-start gap-3 p-6" role="region" aria-labelledby="mcp-delete">
        <div className="min-w-0">
          <h2 id="mcp-delete" className="m-0 text-[15px] font-semibold">
            Delete this server
          </h2>
          <p className="m-0 mt-1 text-sm text-muted-foreground">
            Agents lose its tools at once, and its rules and tool reviews are deleted.{" "}
            {server.auth === "oauth" ? "Every user's sign-in to it is deleted too." : "The secret stays."}
          </p>
        </div>
        <Button type="button" variant="destructive" onClick={() => setDeleting(true)}>
          Delete server
        </Button>
      </Card>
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
  const admin = managesServers();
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
  const tabs = TABS.filter(([k]) => (k === "settings" ? admin : k === "accounts" ? server?.auth === "oauth" : true));
  const at: Tab = tabs.some(([k]) => k === tab) ? tab : "tools";
  // One list from the API: a server's skills are the entries named `skill.<name>`.
  const plainTools = tools.filter((t) => !isSkill(t));
  const skills = tools.filter(isSkill);
  const unreviewed = (k: "tools" | "skills") =>
    (k === "tools" ? plainTools : skills).filter((t) => t.risk === "unreviewed" || changedSinceReview(t)).length;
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
  if (!server)
    return (
      <section>
        <Crumbs trail={[["MCP servers", BASE], [""]]} />
        <Loader />
      </section>
    );
  return (
    <section>
      <Crumbs trail={[["MCP servers", BASE], [server.display_name]]} />
      <Head
        title={server.display_name}
        icon={<ServerLogo catalogKey={server.catalog_key} icon={server.icon} name={server.display_name} size={28} />}
      >
        <StatusPill server={server} />
        {setsRules() && (
          <Button type="button" variant="outline" size="sm" disabled={checking} onClick={checkNow}>
            {checking && <Spinner />}
            {checking ? "Checking…" : "Check now"}
          </Button>
        )}
      </Head>
      <Issues server={server} admin={admin} checking={checking} onCheck={checkNow} />
      {server.auth === "oauth" && server.my_sign_in === "no_access" && at !== "accounts" && (
        <Alert className="mb-4">
          <AlertDescription>
            No access rule lets your agents use {server.display_name}. Ask a workspace admin.
          </AlertDescription>
        </Alert>
      )}
      {server.auth === "oauth" &&
        server.my_sign_in !== "connected" &&
        server.my_sign_in !== "no_access" &&
        at !== "accounts" && (
          <Alert className="mb-4">
            <AlertDescription className="flex flex-wrap items-center justify-between gap-3">
              <span>
                {server.my_sign_in === "needs_sign_in"
                  ? `Your sign-in to ${server.display_name} ended, so your agents can't use it.`
                  : `Your agents use ${server.display_name} with your account. Sign in to it first.`}
              </span>
              <Button asChild variant="outline" size="sm">
                <a href={`${BASE}/${server.id}/accounts`}>
                  {server.my_sign_in === "needs_sign_in" ? "Sign in again" : "Sign in"}
                </a>
              </Button>
            </AlertDescription>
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
              {(k === "tools" || k === "skills") && unreviewed(k) > 0 && <span className="n">{unreviewed(k)}</span>}
              {k === "rules" && <span className="n">{rules.length}</span>}
            </>
          ),
        }))}
      />
      {server.require_secret_grant && (
        <Alert className="mb-4">
          <AlertDescription>Moved from a gateway binding: an agent also needs a grant on its secret.</AlertDescription>
        </Alert>
      )}
      <Problem message={part} />
      {/* The server's name is the page title: each tab's header is level 2 and drops a title that repeats its tab. */}
      <UnderTabs.Provider value={[server.display_name, ...tabs.map(([, label]) => label)]}>
        {at === "tools" && <ToolsTab server={server} tools={plainTools} setTools={setTools} say={say} />}
        {at === "skills" && <ToolsTab server={server} tools={skills} setTools={setTools} say={say} kind="skill" />}
        {at === "rules" && (
          <RulesTab server={server} setServer={setServer} tools={tools} rules={rules} setRules={setRules} say={say} />
        )}
        {at === "accounts" && (
          <AccountsTab
            server={server}
            call={call}
            say={say}
            onChange={(my_sign_in) => setServer({ ...server, my_sign_in })}
          />
        )}
        {at === "check" && <CheckTab server={server} rules={rules} />}
        {at === "settings" && (
          <ConnectionTest
            className="mb-4"
            target={server.display_name}
            steps={[
              {
                name: "Address and sign-in",
                run: async () => {
                  const s = await call((r) => r.checkMcpServerConnection(server.id));
                  setServer(s);
                  // A paused server is checked too, and stays "paused" whatever the answer: its problem says if it failed.
                  if (s.check_problem || !["active", "paused"].includes(s.status))
                    throw new Error(s.check_problem ?? STATUS[s.status][0]);
                  return "answered";
                },
              },
              {
                name: "Tools",
                run: async () => {
                  const listed = await call((r) => r.listMcpServerTools(server.id));
                  setTools(listed);
                  return `${listed.length} listed`;
                },
              },
            ]}
          />
        )}
        {at === "settings" && <SettingsTab key={server.updated_at} server={server} setServer={setServer} say={say} />}
      </UnderTabs.Provider>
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
        <Head title="Requests" />
        <Locked feature="mcpRequests" />
      </section>
    );
  if (Inbox) return <Inbox {...props} />;
  return (
    <section>
      <Head title="Requests" />
      <Empty icon="token">
        Requests are not part of this build. Ask an owner or admin to connect a server or change its access rules.
      </Empty>
    </section>
  );
}

export const pages: Pages = { "access/mcp-servers": McpServers, "access/mcp-requests": McpRequests };
