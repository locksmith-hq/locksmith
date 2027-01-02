// The calls these pages make, answered by sample data without an API.
import { apiIdOf, apiNameOf, isLive, send, type remote } from "../../live";
import {
  HIDE_ALL,
  HOLD_ALL,
  PLAN_FEATURE,
  SAMPLE_CATALOG,
  SAMPLE_REGISTRY,
  samplePreview,
  sampleState,
  type SubjectKind,
} from "../mcp-servers-data";
import { agents, secrets } from "../../kit";
import type { McpRule, McpServer, NewMcpRule } from "@locksmith/control-plane-client";
import { memberName, sessions, viewer } from "../../data";
import { sampleAccounts } from "../McpAccounts";
import { sampleAgentAccess, sampleCallEvents, sampleMap, sampleRulesNaming } from "../mcp-access-data";
import { can } from "../../permissions";
import { useSecrets } from "../gateway-data";
import { useBindings } from "../bindings-data";
import { Alert, AlertDescription } from "@locksmith-hq/ui/alert";

export const BASE = "#/access/mcp-servers";
export const secs = (iso: string) => Math.floor(Date.parse(iso) / 1000);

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
      last_used_at: null,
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
      last_used_at: null,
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
    request_id: null,
  };
}

/** One call: the API's answer, or the sample's. Rejects with the message to show, the problem type kept on it. */
export function call<T>(f: (r: Api) => Promise<T>): Promise<T> {
  return isLive() ? (send(f) as Promise<T>) : f(sampleApi);
}

// ---------------------------------------------------------------------------------------------------------------
// Who the viewer is, and names for the ids the API answers with.

/** Adds, repoints and removes servers. */
export const managesServers = () => can("mcp.servers");
/** Sets every server's rules and defaults, and reviews its tools; anyone may add the narrower rules the API lets them. */
export const setsRules = () => can("mcp.rules");

const subjectApiKind = (k: SubjectKind) =>
  k === "user" ? "member" : k === "agent" ? "agent" : k === "group" ? "group" : "project";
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
export const subjectId = (kind: SubjectKind, key: string) =>
  kind === "group" ? key : (apiIdOf(subjectApiKind(kind), key) ?? key);
/** A person's name (or email) for a user id the API answers with. */
export const personName = (id: string | null) => (id ? subjectName("user", id) : "someone");

/** Secrets the gateway may sign in with: not bound already, and not used by another server. */
export function useCredentialSecrets(servers: readonly McpServer[], except?: string) {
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
