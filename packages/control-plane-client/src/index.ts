// Control-plane client for agents and grants. Types and transport come from @locksmith/sdk.
// Nothing here logs or persists a response body: the enrollment secret only ever lives in
// the object returned to the caller.
import {
  createLocksmith,
  LocksmithError,
  paginate,
  unwrap,
  type components,
  type paths,
  type ProblemFields,
} from "@locksmith/sdk";

export type Agent = components["schemas"]["Agent"];
export type AgentEnrollment = components["schemas"]["AgentEnrollment"];
export type AgentSignIn = components["schemas"]["AgentSignIn"];
export type AgentHooks = components["schemas"]["AgentHooks"];
/** Rules on what an agent may call through the gateway (method, host, path): allow, wait for approval, or deny. */
export type Limits = components["schemas"]["AgentLimits"];
export type LimitRule = components["schemas"]["LimitRule"];
/** One agent call that waits, or waited, for a person's yes. */
export type AgentApproval = components["schemas"]["AgentApproval"];
/** A user's or an agent's ask for access, and what became of it. */
export type AccessRequest = components["schemas"]["AccessRequest"];
export type NewAccessRequest = components["schemas"]["NewAccessRequest"];
export type AccessAnswer = components["schemas"]["AccessAnswer"];
export type AgentGrant = components["schemas"]["AgentGrant"];
export type NewAgent = components["schemas"]["NewAgent"];
export type NewAgentGrant = components["schemas"]["NewAgentGrant"];
export type AuditEvent = components["schemas"]["AuditEvent"];
export type AuditEventPage = components["schemas"]["AuditEventPage"];
export type AuditStatus = components["schemas"]["AuditStatus"];
/**
 * Filters of `GET /v1/audit/events`; they combine with AND. List values are joined with commas on the wire. A `kind`
 * ending in `.*` matches every code under it; `result` `failed` is any outcome other than `ok` and `pending`.
 */
/** The area of the console an audit event belongs to; every event is in exactly one. */
export type AuditCategory = "secrets" | "gateway" | "workspace";
export interface AuditFilter {
  kind?: string[];
  actor?: string[];
  actor_type?: ("agent" | "user" | "serviceaccount" | "service")[];
  target?: string[];
  result?: ("ok" | "pending" | "failed")[];
  /** Project ids: events about their secrets. */
  project?: string[];
  /** Environment ids: events about their secrets. */
  environment?: string[];
  /** Agent session ids: the gateway events of those sessions (what the agent did in them). */
  session?: string[];
  /**
   * Areas of the console: `secrets` (secret values and who may read them), `gateway` (agents, sessions, grants,
   * bindings and the gateway's calls) or `workspace` (sign-ins, users, groups, roles, settings).
   */
  category?: AuditCategory[];
  /** RFC 3339: events at or after it. */
  from?: string;
  /** RFC 3339: events before it. */
  to?: string;
  /** Text in the code, actor, target or attributes, or the agent's or secret's name or member's email. */
  q?: string;
}
/** One log event the API process kept in memory (`GET /v1/admin/diagnostics/logs`), redacted when it was logged. */
export type DiagnosticLog = Omit<components["schemas"]["DiagnosticLog"], "attributes"> & {
  /** The event's fields, redacted: strings, numbers and booleans. */
  attributes: Record<string, unknown>;
};
export type DiagnosticLogPage = Omit<components["schemas"]["DiagnosticLogPage"], "items"> & { items: DiagnosticLog[] };
/** Filters of the diagnostics routes; they combine with AND. */
export interface DiagnosticLogFilter {
  /** RFC 3339: events at or after it. */
  from?: string;
  /** RFC 3339: events before it. */
  to?: string;
  /** `trace`, `debug`, `info`, `warn`, `error`, `critical`. */
  level?: string[];
  service?: string;
  /** The critical flow, e.g. `secret.read`. */
  flow?: string;
  trace_id?: string;
  session_id?: string;
  /** Text in the message or an attribute, case-insensitive. */
  q?: string;
}
export type DiagnosticExportFormat = "ndjson" | "otlp-json" | "csv";
/** A downloaded log export: the file's name as the server named it, its type and its text. */
export interface DiagnosticExport {
  name: string;
  type: string;
  text: string;
}
export type Org = components["schemas"]["Org"];
/** A hold on the whole workspace: what it stops and why (billing, an admin, a security quarantine, a quota). */
export type WorkspaceHold = components["schemas"]["Hold"];
export type InstallUpdate = components["schemas"]["InstallUpdate"];
type Items<P extends keyof paths> = paths[P] extends {
  get: {
    responses: {
      200: { content: { "application/json": { items: (infer T)[] } } };
    };
  };
}
  ? T
  : never;
/** One org the signed-in person belongs to, with their role in it. */
export type OrgMembership = Items<"/v1/orgs">;
export type OrgRole = OrgMembership["role"];
/** One member of the bound org. */
export type Member = Items<"/v1/orgs/current/members">;
export type MemberDetail = components["schemas"]["MemberDetail"];
/** A user an invite search found: someone the caller shares another workspace with, or an expired invite's address. */
export type InviteCandidate = components["schemas"]["InviteCandidate"];
/** What an invite gives besides its role: groups (public ids) and roles on single projects. */
export type InviteAccess = Pick<components["schemas"]["NewInvite"], "groups" | "projects">;
/** An invite as listed: never its token. */
export type Invite = Items<"/v1/orgs/current/invites">;
type Json<R> = R extends { content: { "application/json": infer T } } ? T : never;
/** The create answer: the only time the invite token is returned. Never cache or store it. */
export type InviteCreated = Json<paths["/v1/orgs/current/invites"]["post"]["responses"][201]>;
export type AcceptedInvite = Json<paths["/v1/invites/accept"]["post"]["responses"][200]>;
export type Project = components["schemas"]["Project"];
export type NewProject = components["schemas"]["NewProject"];
/** The signed-in user's own profile, and how they signed in. */
export type Me = components["schemas"]["Me"];
export type Announcement = components["schemas"]["Announcement"];
export type AnnouncementList = components["schemas"]["AnnouncementList"];
export type Environment = components["schemas"]["Environment"];
export type NewEnvironment = components["schemas"]["NewEnvironment"];
export type EnvironmentPatch = components["schemas"]["EnvironmentPatch"];
/** One environment a new project starts with (the workspace's "Default environments"). */
export type ProjectRoles = Json<paths["/v1/orgs/current/project-roles"]["get"]["responses"][200]>;
export type ProjectRole = ProjectRoles["projects"][number]["role"];
/** A built-in policy and whether the workspace enforces it (GP-1 to GP-7). */
export type Policy = components["schemas"]["Policy"];
export type PolicyKey = components["schemas"]["PolicyKey"];
export type Comparison = components["schemas"]["Comparison"];
export type ComparisonPatch = components["schemas"]["ComparisonPatch"];
export type EnvironmentComparison = components["schemas"]["EnvironmentComparison"];
/** Production access on one project, for one member or one group. */
export type ProductionAccess = components["schemas"]["ProductionAccess"];
export type ProductionAccessList = components["schemas"]["ProductionAccessList"];
export type NewProductionAccess = components["schemas"]["NewProductionAccess"];
export type AccessGrant = components["schemas"]["AccessGrant"];
export type NewAccessGrant = components["schemas"]["NewAccessGrant"];
export type NewGrants = components["schemas"]["NewGrants"];
export type GrantTarget = components["schemas"]["GrantTarget"];
export type GivenGrants = components["schemas"]["GivenGrants"];
export type AgentScopeGrant = components["schemas"]["AgentScopeGrant"];
export type AccessGrantPatch = components["schemas"]["AccessGrantPatch"];
/** A share link as listed: never the link, its key or the value. */
export type Share = components["schemas"]["Share"];
export type KubernetesCluster = components["schemas"]["KubernetesCluster"];
export type NewKubernetesCluster = components["schemas"]["NewKubernetesCluster"];
export type ServiceAccount = components["schemas"]["ServiceAccount"];
export type ServiceAccountTrust = components["schemas"]["ServiceAccountTrust"];
export type Trusted = components["schemas"]["Trusted"];
export type ServiceAccountGrant = components["schemas"]["ServiceAccountGrant"];
export type NewServiceAccountGrant = components["schemas"]["NewServiceAccountGrant"];
export type NewShare = components["schemas"]["NewShare"];
/** What the link's page opens with the link key: ciphertext and a sealed data key. */
export type OpenedShare = components["schemas"]["OpenedShare"];
/** A system Locksmith can sync to, with the fields a connection and a sync ask for. */
export type IntegrationProvider = components["schemas"]["ProviderInfo"];
export type ConnectionChoice = components["schemas"]["Choice"];
/** A connection's token sealed in the browser to an environment's seal key, bound to a fresh `credential_ref`. */
export type NewIntegrationCredential = components["schemas"]["NewIntegrationCredential"];
/** An OAuth sign-in started for a connection: open `start_url` in a popup, then read the flow until it is done. */
export type OAuthFlowStarted = components["schemas"]["OAuthFlowStarted"];
export type GithubAppStatus = components["schemas"]["GithubAppStatus"];
export type AwsRoleSetup = components["schemas"]["AwsRoleSetup"];
export type GcpAccessSetup = components["schemas"]["GcpAccessSetup"];
export type GcpServiceAccountSetup = components["schemas"]["GcpServiceAccountSetup"];
export type GithubAppSetupStarted = components["schemas"]["GithubAppSetupStarted"];
/** How an OAuth sign-in went; once done, `credential_ref` names its sealed token set. Never a token. */
export type OAuthFlow = components["schemas"]["OAuthFlow"];
/** A project's sign-in to another system. Secret sign-in fields name secrets of the project, never a value. */
export type Connection = components["schemas"]["Connection"];
export type NewConnection = components["schemas"]["NewConnection"];
export type ConnectionUpdate = components["schemas"]["ConnectionUpdate"];
/** One environment copied to a place in a connected system, with its last run. */
export type Sync = components["schemas"]["Sync"];
export type ImportResult = components["schemas"]["ImportResult"];
export type NewSync = components["schemas"]["NewSync"];
export type SyncUpdate = components["schemas"]["SyncUpdate"];
/** A KMS key: its spec, usage, state and versions. Never key material. */
export type KmsKey = components["schemas"]["KmsKey"];
export type NewKmsKey = components["schemas"]["NewKmsKey"];
export type KmsKeyUpdate = components["schemas"]["KmsKeyUpdate"];
export type KmsDefaults = components["schemas"]["KmsDefaults"];
export type KmsDefaultsUpdate = components["schemas"]["KmsDefaultsUpdate"];
export type KmsKeyVersion = components["schemas"]["KmsKeyVersion"];
export type KmsPublicKey = components["schemas"]["KmsPublicKey"];
/** An agent's right to run some of a key's operations. */
export type KmsGrant = components["schemas"]["KmsGrant"];
export type NewKmsGrant = components["schemas"]["NewKmsGrant"];
export type KmsGrantUpdate = components["schemas"]["KmsGrantUpdate"];
/** The bound workspace's plan, its paid features, its limits (null is unlimited) and what it uses (T12). */
export type Entitlements = Json<paths["/v1/entitlements"]["get"]["responses"][200]>;
/** The caller's built-in role in the bound workspace, and the permissions they hold there by key. */
export type MyPermissions = Json<paths["/v1/orgs/current/permissions"]["get"]["responses"][200]>;
/** Release toggles, evaluated, by key. A `null` result means "use the default written in the code". */
export type Flags = Json<paths["/v1/flags"]["get"]["responses"][200]>;
export type DefaultEnvironment = Json<
  paths["/v1/orgs/current/default-environments"]["get"]["responses"][200]
>["items"][number];
/** The caller's inbox: newest items first, and how many are unread (N1). */
export type NotificationPage = Json<paths["/v1/notifications"]["get"]["responses"][200]>;
export type Notification = NotificationPage["items"][number];
export type NotifyKind = Notification["kind"];
/** One row of the org's rules: whether a kind goes to the owners' inbox or email. */
export type NotificationRule = Json<paths["/v1/notification-rules"]["get"]["responses"][200]>["rules"][number];
/** The channels this deployment can deliver, and whether email is on for the org. */
export type NotificationChannels = Json<paths["/v1/notification-channels"]["get"]["responses"][200]>;
export type AgentBlock = Json<paths["/v1/agents/{agent_id}/block"]["put"]["responses"][200]>;
/** One agent session, one conversation of the agent: ids, what it used and times; never a token. */
export type AgentSession = Json<paths["/v1/agent-sessions"]["get"]["responses"][200]>["items"][number];
export type AgentProfileList = Json<paths["/v1/agent-profiles"]["get"]["responses"][200]>;
export type AgentProfile = AgentProfileList["items"][number];
/** One of the org's gateway bindings (GW-1): which secret may go to which upstream. Never a secret value. */
export type GatewayBinding = Json<paths["/v1/gateway-bindings"]["post"]["responses"][201]>;
/** What the saved user of a database may do. */
export type DatabaseAccount = Json<paths["/v1/gateway-bindings/{binding_id}/test"]["post"]["responses"][200]>;
export type NewGatewayBinding = NonNullable<
  paths["/v1/gateway-bindings"]["post"]["requestBody"]
>["content"]["application/json"];
export type GatewayBindingUpdate = NonNullable<
  paths["/v1/gateway-bindings/{binding_id}"]["put"]["requestBody"]
>["content"]["application/json"];
export type Secret = components["schemas"]["Secret"];
export type SecretUsage = components["schemas"]["SecretUsage"];
export type SecretVersion = components["schemas"]["SecretVersion"];
/** An environment's seal key: public half and the core's signature. Check it before sealing to it. */
export type SealKey = Json<
  paths["/v1/projects/{project_id}/environments/{environment_id}/seal-key"]["get"]["responses"][200]
>;
/** A version the browser sealed: ciphertext and an HPKE-sealed data key only, never the value. */
export type NewSealedVersion = NonNullable<
  paths["/v1/projects/{project_id}/environments/{environment_id}/secrets/{secret_id}/sealed-versions"]["post"]["requestBody"]
>["content"]["application/json"];
export type NewSecret = components["schemas"]["NewSecret"];
export type Patch = components["schemas"]["Patch"];
export type WorkloadIdentity = components["schemas"]["WorkloadIdentity"];
export type NewWorkloadIdentity = components["schemas"]["NewWorkloadIdentity"];
export type WorkloadCondition = components["schemas"]["ConditionView"];
export type McpLayer = components["schemas"]["McpLayer"];
export type McpToolSetting = components["schemas"]["McpToolSetting"];
export type McpClient = components["schemas"]["McpClient"];
export type HubConnection = components["schemas"]["HubConnectionView"];
export type HubConnectionPatch = components["schemas"]["HubConnectionPatch"];
/** A server the org can connect from the catalog: its URL and credential shape. */
export type McpCatalogEntry = components["schemas"]["McpCatalogEntry"];
export type McpRegistryServer = components["schemas"]["McpRegistryServer"];
export type McpRegistryList = components["schemas"]["McpRegistryList"];
export type McpProbe = components["schemas"]["McpProbe"];
/** A repository whose CI job scans it for keys. */
export type ScanSource = components["schemas"]["ScanSource"];
/** Where a scan found a key. Never the key: Locksmith does not have it. */
export type ScanFinding = components["schemas"]["ScanFinding"];
export type ScanSettings = components["schemas"]["ScanSettings"];
export type FindingDecision = components["schemas"]["FindingDecision"];
export type FindingFilter = NonNullable<paths["/v1/scan/findings"]["get"]["parameters"]["query"]>;
/** An upstream MCP server the org connected. Its credential names a secret, never a value. */
export type McpServer = components["schemas"]["McpServer"];
export type NewMcpServer = components["schemas"]["NewMcpServer"];
export type McpChangePolicy = components["schemas"]["McpChangePolicy"];
export type McpChangeException = components["schemas"]["McpChangeException"];
export type McpServerPatch = components["schemas"]["McpServerPatch"];
/** Locksmith as an admin registered it at a server's vendor by hand. Its secret is named by a sealed ref, never sent. */
export type McpManualClient = components["schemas"]["McpManualClient"];
export type NewMcpSignIn = components["schemas"]["NewMcpSignIn"];
export type NewMcpAccountSignIn = components["schemas"]["NewMcpAccountSignIn"];
/** One of the caller's own accounts at an MCP server. Never a token. */
export type McpAccount = components["schemas"]["McpAccount"];
export type McpAccountAgent = components["schemas"]["McpAccountAgent"];
export type McpAccountList = components["schemas"]["McpAccountList"];
export type McpAccountPatch = components["schemas"]["McpAccountPatch"];
export type McpServerCredential = components["schemas"]["ServerCredential"];
export type McpGrantMax = components["schemas"]["GrantMax"];
/** One tool the gateway saw on a server, with its reviewed risk. */
export type McpServerTool = components["schemas"]["McpTool"];
export type McpToolRisk = components["schemas"]["ToolRisk"];
/** One access rule on a server: who, which tools, and allow, approve or deny. */
export type McpRule = components["schemas"]["McpRule"];
export type NewMcpRule = components["schemas"]["NewMcpRuleBody"];
/** What one agent gets on each of a server's tools. */
export type McpAccessCheck = components["schemas"]["AccessCheck"];
export type McpDefaultAccess = components["schemas"]["McpDefaultAccess"];
export type McpDefaultEffect = components["schemas"]["McpDefaultEffect"];
export type McpAccessPreviewRequest = components["schemas"]["AccessPreviewRequest"];
export type McpAccessPreview = components["schemas"]["AccessPreview"];
/** One tool's answer in an access check: allow, approve (held for a person) or hide. */
export type McpToolAnswer = components["schemas"]["ToolAnswer"];
/** What one agent gets on every MCP server. */
export type AgentMcpAccess = components["schemas"]["AgentMcpAccess"];
/** Agents by MCP servers: each cell counts the tools an agent calls freely, after approval, or not at all. */
export type McpAccessMap = components["schemas"]["McpAccessMap"];
/** Which agents a map or a rules list covers: every agent (owners and admins), a project's, or the caller's own. */
export type McpAccessScope = { projectId?: string; mine?: boolean };
/** One gateway binding, non-secret fields only (never a password, template, secret id or key). */
export type BindingSummary = components["schemas"]["BindingSummary"];
export type BindingKind = components["schemas"]["BindingKind"];
export type Problem = components["schemas"]["Problem"];

/** Non-secret fields of a binding as label/value pairs for display, in a fixed order per kind; unset fields are skipped. */
export function bindingDetails(b: BindingSummary): Array<[label: string, value: string]> {
  const rows: Array<[string, string | number | boolean | null | undefined]> =
    b.kind === "pg"
      ? [
          ["Host", b.host],
          ["Port", b.port],
          ["User", b.user],
          ["Database", b.database],
          ["TLS", b.tls],
        ]
      : b.kind === "http"
        ? [
            ["Origin", b.origin],
            ["Header", b.header],
          ]
        : b.kind === "git"
          ? [
              ["Host", b.host],
              ["Repo", b.repo],
            ]
          : b.kind === "mcp"
            ? [
                ["Upstream", b.origin],
                ["Header", b.header],
                ["Other tools", b.default_decision],
                ...(["allow", "hold", "deny", "hide"] as const).map((d): [string, string] => [
                  d[0]!.toUpperCase() + d.slice(1),
                  (b.tools ?? [])
                    .filter((t) => t.decision === d)
                    .map((t) => t.name)
                    .join(", "),
                ]),
              ]
            : [
                ["Role", b.role],
                ["Region", b.region],
                ["Vend credentials", b.vend == null ? null : b.vend ? "yes" : "no"],
                ["Max duration", b.max_duration_secs == null ? null : `${b.max_duration_secs}s`],
                ["Allowed actions", b.allowed_actions == null ? null : b.allowed_actions.join(", ") || "none"],
              ];
  return rows
    .filter((r): r is [string, string | number | boolean] => r[1] != null && r[1] !== "")
    .map(([l, v]) => [l, String(v)]);
}

/** The audit views' outcome filter: denials (any denied outcome or a `relay.denied` event) or redaction failures. */
export type AuditOutcomeFilter = "all" | "denied" | "redaction_failed";
export const auditOutcomeMatches = (e: AuditEvent, f: AuditOutcomeFilter): boolean =>
  f === "all" ||
  (f === "denied" ? e.outcome === "denied" || e.kind === "relay.denied" : e.outcome === "redaction_failed");

/** True when a condition value is a trailing-`*` prefix match (broader than an exact match). */
export const isPrefixPattern = (c: WorkloadCondition): boolean => c.pattern.endsWith("*");
export const hasPrefixCondition = (conditions: readonly WorkloadCondition[] = []): boolean =>
  conditions.some(isPrefixPattern);

export type WorkloadPreset = "github" | "kubernetes";
export interface WorkloadForm {
  name: string;
  agentId: string;
  audience: string;
  preset: WorkloadPreset;
  /** Kubernetes only: the cluster's https issuer URL. */
  issuer?: string;
  /** GitHub: owner/repo (pinned subject). */
  repository?: string;
  ref?: string;
  environment?: string;
  /** Kubernetes: compiled to `sub` = `system:serviceaccount:<namespace>:<serviceaccount>`. */
  namespace?: string;
  serviceaccount?: string;
}

/** Builds the create request from a preset form. Carries no token or secret field by construction. */
export function buildWorkloadIdentity(f: WorkloadForm): NewWorkloadIdentity {
  const conditions: WorkloadCondition[] = [];
  const add = (claim: string, pattern?: string) => {
    const v = pattern?.trim();
    if (v) conditions.push({ claim, pattern: v });
  };
  if (f.preset === "github") {
    add("repository", f.repository);
    add("ref", f.ref);
    add("environment", f.environment);
    return {
      name: f.name.trim(),
      agent_id: f.agentId,
      audience: f.audience.trim(),
      issuer_kind: "github",
      conditions,
    };
  }
  const ns = f.namespace?.trim(),
    sa = f.serviceaccount?.trim();
  if (ns && sa) add("sub", `system:serviceaccount:${ns}:${sa}`);
  return {
    name: f.name.trim(),
    agent_id: f.agentId,
    audience: f.audience.trim(),
    issuer_kind: "oidc",
    issuer: f.issuer?.trim(),
    conditions,
  };
}

/** A trusted agent platform as the console's form gives it. */
export interface AgentPlatformForm {
  name: string;
  /** The platform's https issuer URL, the `iss` of the grants it signs. */
  issuer: string;
  /** Optional: only agents of this platform workspace may sign in (the grant's `workspace` claim). */
  workspace?: string;
  /** Your organization's id on the platform (the grant's `tenant` claim). Required when all its customers share `issuer`. */
  organization?: string;
  /** What every new agent of the platform starts with: a whole project (`environmentId` absent) or one environment. */
  access: { projectId: string; environmentId?: string }[];
}

/**
 * Builds the create request for a trusted agent platform (`wag`). It names no agent: each agent of the platform becomes
 * an agent of its own on its first sign-in, with `access` as its starting grants. No audience: the API sets it.
 */
export function buildAgentPlatform(f: AgentPlatformForm): NewWorkloadIdentity {
  const workspace = f.workspace?.trim();
  const organization = f.organization?.trim();
  return {
    name: f.name.trim(),
    issuer_kind: "wag",
    issuer: f.issuer.trim(),
    conditions: [
      ...(organization ? [{ claim: "tenant", pattern: organization }] : []),
      ...(workspace ? [{ claim: "workspace", pattern: workspace }] : []),
    ],
    access: f.access.map((a) =>
      a.environmentId ? { project_id: a.projectId, environment_id: a.environmentId } : { project_id: a.projectId },
    ),
  };
}

export class ApiError extends LocksmithError {
  /**
   * `type` is the problem's type URN (`urn:locksmith:problem:<slug>`), when the API sent one. `problem` keeps the
   * rest of the API's problem (its `status` and any extra fields), so a page can tell one refusal from another.
   */
  constructor(status: number, message: string, type?: string, problem: ProblemFields = {}) {
    super(status, {
      ...problem,
      status,
      detail: message,
      ...(type ? { type } : {}),
    });
    this.name = "ApiError";
  }
}

export interface Client {
  listAgents(): Promise<Agent[]>;
  createAgent(body: NewAgent): Promise<AgentEnrollment>;
  deleteAgent(id: string): Promise<void>;
  rotateEnrollment(id: string): Promise<AgentEnrollment>;
  listGrants(agentId: string): Promise<AgentGrant[]>;
  /** The grants of every agent, in a few large pages. */
  listAllGrants(): Promise<AgentGrant[]>;
  createGrant(agentId: string, body: NewAgentGrant): Promise<AgentGrant>;
  revokeGrant(agentId: string, grantId: string): Promise<void>;
  /** One page of audit events, newest first. Pass the previous page's `next` as `cursor`. */
  listAuditEvents(opts?: { cursor?: string | null; limit?: number; filter?: AuditFilter }): Promise<AuditEventPage>;
  auditStatus(): Promise<AuditStatus>;
  getOrg(id: string): Promise<Org>;
  /** A signed-in person creates a team org and becomes its owner. Works from a client with no org. */
  createOrg(name: string): Promise<Org>;
  /** Owner or admin. The request is bound to `orgId` itself, whichever org the client was created with. */
  renameOrg(orgId: string, name: string): Promise<Org>;
  /** Owner only; refused (409) while the org holds a secret. */
  deleteOrg(orgId: string): Promise<void>;
  /** The orgs the signed-in person belongs to. With the dev org header: that org alone, as owner. */
  listOrgs(): Promise<OrgMembership[]>;
  /**
   * A request to a route this client has no typed method for: the routes a paid build adds to the Rust API,
   * which the open contract does not describe. Same token, org header and error type as every other method.
   */
  send<T = unknown>(
    method: "GET" | "POST" | "PUT" | "PATCH" | "DELETE",
    path: `/v1/${string}`,
    body?: unknown,
  ): Promise<T>;
  /**
   * Opens the stream that says what changed in the bound org (`GET /v1/live/stream`): the raw answer, whose body is
   * server-sent events for as long as `signal` is not aborted. Not one of the requests in flight: it does not end.
   */
  openLiveStream(signal: AbortSignal): Promise<Response>;
  /** Members of the bound org. */
  listMembers(): Promise<Member[]>;
  /** One member, their groups and the projects they can open. A member reads only their own (403 otherwise). */
  getMember(userId: string): Promise<MemberDetail>;
  /** Owners and admins only; the last owner cannot be demoted (409). */
  setMemberRole(userId: string, role: OrgRole): Promise<Member>;
  /** Removes a member of the bound org; with the caller's own id it is "leave". The last owner stays (409). */
  removeMember(userId: string): Promise<void>;
  /**
   * Owners and admins: blocks every agent the person connected, and any they connect while it lasts (the Connect
   * page refuses them). An admin never blocks an owner.
   */
  blockMemberAgents(
    userId: string,
    end: { duration: "1h" | "24h" | "indefinite" } | { until: string },
  ): Promise<AgentBlock>;
  /** Ends the block on a person's agents. */
  unblockMemberAgents(userId: string): Promise<AgentBlock>;
  /**
   * Invites an address. Pass the returned `token` on yourself (it is shown this once) unless `emailed` says the server
   * sent it. `access` gives groups and project roles on accept, where the build and plan have them.
   */
  createInvite(email: string, role: OrgRole, access?: InviteAccess): Promise<InviteCreated>;
  listInvites(): Promise<Invite[]>;
  /** Users to invite whose name or email contains `q`: people the caller shares another workspace with, and lapsed invites. */
  findInviteCandidates(q: string): Promise<InviteCandidate[]>;
  revokeInvite(id: string): Promise<void>;
  /** Joins the inviting org. The token goes in the body; any failure is the same 404. */
  acceptInvite(token: string): Promise<AcceptedInvite>;
  listProjects(): Promise<Project[]>;
  createProject(body: NewProject): Promise<Project>;
  updateProject(id: string, body: Patch): Promise<Project>;
  /** Deletes the project with its environments, secrets and grants. Refused while it has an encryption key. */
  deleteProject(id: string): Promise<void>;
  listEnvironments(projectId: string): Promise<Environment[]>;
  /** The environments of every project the caller may open, in a few large pages. */
  listAllEnvironments(): Promise<Environment[]>;
  createEnvironment(projectId: string, body: NewEnvironment): Promise<Environment>;
  updateEnvironment(projectId: string, envId: string, body: EnvironmentPatch): Promise<Environment>;
  /** Which differences between a project's environments are on purpose (whoever has a role on the project). */
  getEnvironmentComparison(projectId: string): Promise<Comparison>;
  /** Names are for whoever may add a secret there, `compared` for the project's admins. */
  updateEnvironmentComparison(projectId: string, envId: string, body: ComparisonPatch): Promise<EnvironmentComparison>;
  /** Deletes the environment with its secrets and their grants. */
  deleteEnvironment(projectId: string, envId: string): Promise<void>;
  /** The environments a new project starts with, in order. Existing projects keep theirs when it changes. */
  /** The caller's own project roles: one role on every project, and roles on single projects. */
  projectRoles(): Promise<ProjectRoles>;
  /** What the caller may do in the bound workspace: their role, and each permission they hold. */
  myPermissions(): Promise<MyPermissions>;
  /** What the bound workspace's plan allows. Never gates reading or writing a secret. */
  entitlements(): Promise<Entitlements>;
  /** Release toggles. Empty on a build with no flag store: every flag uses its code default. */
  flags(): Promise<Flags>;
  listDefaultEnvironments(): Promise<DefaultEnvironment[]>;
  /** The workspace's built-in policies, each with whether it is on. */
  listPolicies(): Promise<Policy[]>;
  /** Turn a built-in policy on or off for the workspace (owners). */
  setPolicy(key: PolicyKey, enabled: boolean): Promise<Policy>;
  /** Who holds production access on a project, and whether the caller may give and remove it. */
  listProductionAccess(projectId: string): Promise<ProductionAccessList>;
  /** Give a member production access on a project (workspace owners and admins, project admins). */
  giveProductionAccess(projectId: string, body: NewProductionAccess): Promise<ProductionAccess>;
  removeProductionAccess(projectId: string, accessId: string): Promise<void>;
  /** Keys and environments given to people and groups: on projects the caller manages, and the caller's own. */
  listAccessGrants(filter?: { project_id?: string; user_id?: string; secret_id?: string }): Promise<AccessGrant[]>;
  /** Give a member one key or a whole environment (workspace owners and admins, project admins). */
  giveAccessGrant(body: NewAccessGrant): Promise<AccessGrant>;
  /** Renew a grant (`expires_at`, `null` for until removed) or change whether it writes. */
  changeAccessGrant(grantId: string, body: AccessGrantPatch): Promise<AccessGrant>;
  removeAccessGrant(grantId: string): Promise<void>;
  /**
   * Give users and agents keys, whole environments or whole projects in one call (all or nothing). A whole environment
   * or project includes secrets added later.
   */
  giveGrants(body: NewGrants): Promise<GivenGrants>;
  /** Whole environments and projects given to agents, in projects the caller may open. */
  listAgentScopeGrants(agentId?: string): Promise<AgentScopeGrant[]>;
  revokeAgentScopeGrant(grantId: string): Promise<void>;
  /**
   * Share links: every one for workspace owners and admins, a project's for its admins, the caller's own for anyone
   * else. With `projectId`, only that project's links.
   */
  listShares(projectId?: string): Promise<Share[]>;
  /** Make a share link. The body carries only sealed blobs, the link's public key and a lookup, never the link. */
  createShare(body: NewShare): Promise<Share>;
  revokeShare(shareId: string): Promise<void>;
  /** Whether the link still opens: rejects with a `404` when it does not. Counts no view (no sign-in needed). */
  checkShare(lookup: string): Promise<void>;
  /** The link's page: counts a view (no sign-in needed). */
  openShare(lookup: string): Promise<OpenedShare>;
  /** The Kubernetes clusters that pull one of a project's environments (those who manage the project). */
  listKubernetesClusters(projectId: string): Promise<KubernetesCluster[]>;
  /** The body carries the token's lookup hash and public key, never the token. */
  createKubernetesCluster(body: NewKubernetesCluster): Promise<KubernetesCluster>;
  removeKubernetesCluster(clusterId: string): Promise<void>;
  /** The identities of CI jobs and servers (owners and admins). */
  listServiceAccounts(): Promise<ServiceAccount[]>;
  createServiceAccount(name: string): Promise<ServiceAccount>;
  renameServiceAccount(accountId: string, name: string): Promise<ServiceAccount>;
  /** Paused, it can neither sign in nor use a token it has. */
  setServiceAccountPaused(accountId: string, paused: boolean): Promise<ServiceAccount>;
  deleteServiceAccount(accountId: string): Promise<void>;
  listServiceAccountTrusts(accountId: string): Promise<ServiceAccountTrust[]>;
  /** Lets one CI job or workload sign in as the account. */
  createServiceAccountTrust(accountId: string, trusted: Trusted): Promise<ServiceAccountTrust>;
  deleteServiceAccountTrust(accountId: string, trustId: string): Promise<void>;
  /** What the account may read, on the projects the caller manages. */
  listServiceAccountGrants(accountId: string): Promise<ServiceAccountGrant[]>;
  /** Needs a recent second step. Giving the same again renews it. */
  giveServiceAccountGrant(accountId: string, body: NewServiceAccountGrant): Promise<ServiceAccountGrant>;
  removeServiceAccountGrant(accountId: string, grantId: string): Promise<void>;
  /** The systems Locksmith can connect to. */
  listIntegrationProviders(): Promise<IntegrationProvider[]>;
  /** A project's connections (those who manage the project). */
  listConnections(projectId: string): Promise<Connection[]>;
  /** Every connection of the workspace, with a project or without (owners and admins). */
  listWorkspaceConnections(): Promise<Connection[]>;
  /** Without a `project_id` the connection belongs to the workspace (owners and admins). */
  createConnection(body: NewConnection): Promise<Connection>;
  updateConnection(connectionId: string, body: ConnectionUpdate): Promise<Connection>;
  /** What a sync's target field may name, listed by the provider through the connection (its `options`). */
  /** `repository` (`owner/name`) is for the field `environment` of a GitHub connection. */
  connectionOptions(connectionId: string, field: string, repository?: string): Promise<ConnectionChoice[]>;
  /** Check now: the gateway signs in with the saved connection; a refused sign-in comes back as status `failing`. */
  checkConnection(connectionId: string): Promise<Connection>;
  /**
   * Sets the other projects whose syncs may use the connection (managers of its project and of each one), and with
   * `allProjects` whether every project of the workspace may (owners and admins only).
   */
  shareConnection(connectionId: string, projectIds: string[], allProjects?: boolean): Promise<Connection>;
  /**
   * Stores a token typed in the connect dialog, sealed in this browser to the workspace's own seal key (see
   * `getProjectIntegrationSealKey`). Returns its `credential_ref`, which a connection's secret sign-in field names (`{ credential_ref }`).
   */
  createIntegrationCredential(projectId: string, body: NewIntegrationCredential): Promise<string>;
  /** The workspace's own seal key, which every connection's sign-in is sealed to (owners and admins). */
  getWorkspaceSealKey(): Promise<SealKey>;
  /** The same key, for those who manage this project. */
  getProjectIntegrationSealKey(projectId: string): Promise<SealKey>;
  createWorkspaceIntegrationCredential(body: NewIntegrationCredential): Promise<string>;
  /** The providers this install can sign in to with OAuth (an OAuth app is set up on its gateway). */
  listOAuthApps(): Promise<string[]>;
  /** Starts an OAuth sign-in for a project's connection. */
  startOAuthFlow(projectId: string, provider: string): Promise<OAuthFlowStarted>;
  /** The same for a global connection, which has no project. */
  startWorkspaceOAuthFlow(provider: string): Promise<OAuthFlowStarted>;
  /** How a sign-in this user started went. */
  getOAuthFlow(flowId: string): Promise<OAuthFlow>;
  /** What a role for an AWS connection must trust (the gateway's identity, this workspace as external id). */
  getAwsRole(): Promise<AwsRoleSetup>;
  /** What a service account for a Google Cloud connection must be named, and whom it must trust. */
  getGcpServiceAccount(): Promise<GcpServiceAccountSetup>;
  /** The install's GitHub App, and whether one can be made here (owners and admins). */
  getGithubApp(): Promise<GithubAppStatus>;
  /** Starts making the install's own GitHub App, in `organization` or the creator's own account. */
  startGithubAppSetup(organization?: string): Promise<GithubAppSetupStarted>;
  /** Removes the connection and its syncs; what they wrote stays in the other system. */
  deleteConnection(connectionId: string): Promise<void>;
  /** A project's syncs with their last run (those who manage the project). */
  listSyncs(projectId: string): Promise<Sync[]>;
  createSync(body: NewSync): Promise<Sync>;
  updateSync(syncId: string, body: SyncUpdate): Promise<Sync>;
  /** Removes a sync; with `removeKeys` the gateway first deletes every key it wrote in the other system. */
  deleteSync(syncId: string, removeKeys?: boolean): Promise<void>;
  /** Runs a sync now through the gateway; the answer carries the run's state and counts. */
  runSync(syncId: string): Promise<Sync>;
  /** Copies the keys the sync's place in the other system holds into its environment, sealed by the gateway. */
  importSync(syncId: string, overwrite: boolean): Promise<ImportResult>;
  /** A project's KMS keys, by name (the project's viewers). */
  listKmsKeys(projectId: string): Promise<KmsKey[]>;
  createKmsKey(body: NewKmsKey): Promise<KmsKey>;
  getKmsKey(keyId: string): Promise<KmsKey>;
  /** Description, on/off, retiring old versions and the rotation schedule (`rotation_days` 0 turns it off). */
  updateKmsKey(keyId: string, body: KmsKeyUpdate): Promise<KmsKey>;
  /** Makes a new primary version; older ones still decrypt and verify until retired. */
  rotateKmsKey(keyId: string): Promise<KmsKey>;
  /** What a new key and a deletion start with when left out (`rotation_days` null: manual only). */
  getKmsDefaults(): Promise<KmsDefaults>;
  /** Changes the KMS defaults (owners and admins); `rotation_days` 0 makes new keys manual only. */
  setKmsDefaults(body: KmsDefaultsUpdate): Promise<KmsDefaults>;
  /** Marks the key pending deletion; it is gone for good after `waitingDays` (7 to 30, the workspace's default). */
  scheduleKmsKeyDeletion(keyId: string, waitingDays?: number): Promise<KmsKey>;
  /** Takes a pending deletion back; the key comes back disabled. */
  cancelKmsKeyDeletion(keyId: string): Promise<KmsKey>;
  listKmsKeyVersions(keyId: string): Promise<KmsKeyVersion[]>;
  /** The public key of an asymmetric key: its current version, or the one asked for. */
  getKmsPublicKey(keyId: string, version?: number): Promise<KmsPublicKey>;
  listKmsGrants(keyId: string): Promise<KmsGrant[]>;
  createKmsGrant(keyId: string, body: NewKmsGrant): Promise<KmsGrant>;
  updateKmsGrant(keyId: string, grantId: string, body: KmsGrantUpdate): Promise<KmsGrant>;
  deleteKmsGrant(keyId: string, grantId: string): Promise<void>;
  /** Restrict a secret, or open it to its project again (workspace owners and admins, project admins). */
  setSecretRestricted(projectId: string, envId: string, secretId: string, restricted: boolean): Promise<void>;
  /** Restrict every secret of an environment, or open them again. */
  setEnvironmentRestricted(projectId: string, envId: string, restricted: boolean): Promise<void>;
  /** Replaces that list (owners and admins). */
  setDefaultEnvironments(items: { name: string; production?: boolean }[]): Promise<DefaultEnvironment[]>;
  /**
   * Secret metadata, plus browser-sealed writes. The client has no method that sends or reads a plaintext value: a
   * new version is sealed before it reaches here ([`createSealedVersion`]).
   */
  listSecrets(projectId: string, envId: string): Promise<Secret[]>;
  /** The secrets (names and metadata) of every environment the caller may open, in a few large pages. */
  listAllSecrets(): Promise<Secret[]>;
  getSecret(projectId: string, envId: string, secretId: string): Promise<Secret>;
  /** What the AWS role behind a cloud role must trust, and the template that makes it. */
  getSecretAwsRole(projectId: string, envId: string, secretId: string): Promise<AwsRoleSetup>;
  /** The gateway assumes the AWS role once, for a cloud role, and saves nothing. Returns the account it reached. */
  testSecretAwsRole(
    projectId: string,
    envId: string,
    secretId: string,
    role: { role_arn: string; region: string },
  ): Promise<{ account_id: string }>;
  /** What a Google Cloud project must trust to let agents in with a cloud role. */
  getSecretGcpAccess(projectId: string, envId: string, secretId: string): Promise<GcpAccessSetup>;
  /** The gateway signs in to Google Cloud once, for a cloud role, and saves nothing. Returns the project it reached. */
  testSecretGcpAccess(
    projectId: string,
    envId: string,
    secretId: string,
    access: { provider: string; service_account?: string },
  ): Promise<{ project_number: string }>;
  listSecretVersions(projectId: string, envId: string, secretId: string): Promise<SecretVersion[]>;
  /** Bring back an older version's value as a new version on top (the gateway re-seals it; no value passes here). */
  restoreSecretVersion(projectId: string, envId: string, secretId: string, version: number): Promise<SecretVersion>;
  createSecret(projectId: string, envId: string, body: NewSecret): Promise<Secret>;
  deleteSecret(projectId: string, envId: string, secretId: string): Promise<void>;
  /** What uses a secret (MCP servers, bindings, integrations, grants, shares), to confirm a delete knowingly. */
  listSecretUsages(projectId: string, envId: string, secretId: string): Promise<SecretUsage[]>;
  getSealKey(projectId: string, envId: string): Promise<SealKey>;
  createSealedVersion(
    projectId: string,
    envId: string,
    secretId: string,
    body: NewSealedVersion,
  ): Promise<SecretVersion>;
  listWorkloadIdentities(): Promise<WorkloadIdentity[]>;
  createWorkloadIdentity(body: NewWorkloadIdentity): Promise<WorkloadIdentity>;
  deleteWorkloadIdentity(id: string): Promise<void>;
  /** Every MCP tool of both layers with its default and the org's switch. */
  listMcpTools(): Promise<McpToolSetting[]>;
  /** Turn one MCP tool on or off. Enforced server-side: a client cannot list or call an off tool. */
  setMcpTool(layer: McpLayer, tool: string, enabled: boolean): Promise<McpToolSetting>;
  /** MCP clients that signed in, revoked ones included. */
  listMcpClients(): Promise<McpClient[]>;
  /** The servers the org can connect in a few clicks. */
  listMcpCatalog(): Promise<McpCatalogEntry[]>;
  /** Remote servers from the MCP Registry the API mirrors, matching `search`. */
  listMcpRegistry(search?: string, cursor?: string): Promise<McpRegistryList>;
  /** The repositories that are scanned, by name. */
  listScanSources(): Promise<ScanSource[]>;
  /** `owner/name` on GitHub. Nothing is read from it: its own workflow scans it. */
  createScanSource(name: string): Promise<ScanSource>;
  /** Its findings go with it. */
  deleteScanSource(sourceId: string): Promise<void>;
  /** One page of what scans found, newest first. */
  listScanFindings(filter: FindingFilter): Promise<{ items: ScanFinding[]; next?: string | null }>;
  getScanFinding(findingId: string): Promise<ScanFinding>;
  /** Closes a finding, or opens it again. */
  decideScanFinding(findingId: string, body: FindingDecision): Promise<ScanFinding>;
  getScanSettings(): Promise<ScanSettings>;
  setScanSettings(body: ScanSettings): Promise<ScanSettings>;
  /** The org's MCP servers. */
  listMcpServers(): Promise<McpServer[]>;
  getMcpServer(serverId: string): Promise<McpServer>;
  /** Owners and admins. */
  createMcpServer(body: NewMcpServer): Promise<McpServer>;
  updateMcpServer(serverId: string, body: McpServerPatch): Promise<McpServer>;
  /** Owners, admins and the server's stewards: the gateway checks the server now; returns it with its new status. */
  checkMcpServerConnection(serverId: string): Promise<McpServer>;
  /** Owners and admins: the gateway tries an address with no credential and says how the server signs in. */
  probeMcpServer(url: string): Promise<McpProbe>;
  /** A custom server's logo: a PNG, JPEG or WebP data URL, or `null` to remove it. Owners and admins only. */
  setMcpServerIcon(serverId: string, icon: string | null): Promise<McpServer>;
  deleteMcpServer(serverId: string): Promise<void>;
  /** The tools the gateway saw on a server. */
  /** Starts signing in to a server being connected; the server is then saved with the finished flow's id. */
  startMcpSignIn(body: NewMcpSignIn): Promise<OAuthFlowStarted>;
  /** The caller's own accounts at a server, and which of their agents use them. */
  listMcpAccounts(serverId: string): Promise<McpAccountList>;
  /** Starts signing in with a new account, or again with one the caller has. */
  startMcpAccountSignIn(serverId: string, body: NewMcpAccountSignIn): Promise<OAuthFlowStarted>;
  updateMcpAccount(serverId: string, accountId: string, body: McpAccountPatch): Promise<McpAccount>;
  deleteMcpAccount(serverId: string, accountId: string): Promise<void>;
  /** The account one of the caller's agents uses; null for the default one. */
  setMcpAgentAccount(serverId: string, agentId: string, accountId: string | null): Promise<void>;
  listMcpServerTools(serverId: string): Promise<McpServerTool[]>;
  reviewMcpTool(serverId: string, tool: string, risk: McpToolRisk): Promise<McpServerTool>;
  listMcpRules(serverId: string): Promise<McpRule[]>;
  createMcpRule(serverId: string, body: NewMcpRule): Promise<McpRule>;
  deleteMcpRule(serverId: string, ruleId: string): Promise<void>;
  /** What one agent would get on each of the server's tools now. */
  checkMcpAccess(serverId: string, agentId: string): Promise<McpAccessCheck>;
  /** What a change to a server's defaults or exceptions would do to every agent, before it is saved. */
  previewMcpAccess(serverId: string, body: McpAccessPreviewRequest): Promise<McpAccessPreview>;
  /** What one agent gets on every server: its own people, a project's people and admins may look. */
  getAgentMcpAccess(agentId: string): Promise<AgentMcpAccess>;
  /** Agents by servers, for every agent (owners and admins), a project's agents, or the caller's own. */
  getMcpAccessMap(scope?: McpAccessScope): Promise<McpAccessMap>;
  /** The rules on every server that name a project, or the caller (themselves, their groups, their agents). */
  listMcpRulesNaming(scope: McpAccessScope): Promise<McpRule[]>;
  /** The gateway's bindings for the org, non-secret fields only. */
  listBindings(): Promise<BindingSummary[]>;
  /** The org's gateway bindings, by name (the shared gateway reads them). */
  listGatewayBindings(): Promise<GatewayBinding[]>;
  createGatewayBinding(body: NewGatewayBinding): Promise<GatewayBinding>;
  replaceGatewayBinding(bindingId: string, body: GatewayBindingUpdate): Promise<GatewayBinding>;
  deleteGatewayBinding(bindingId: string): Promise<void>;
  /** The gateway signs in to a saved database once and says what its user may do. */
  testGatewayBinding(bindingId: string): Promise<DatabaseAccount>;
  /** Revoke a client by its row `id` (not the OAuth `client_id`). Idempotent. */
  revokeMcpClient(id: string): Promise<McpClient>;
  /** The apps people authorized on the hub MCP: your own, or everyone's for an owner or admin. */
  listHubConnections(): Promise<HubConnection[]>;
  /** Narrow (or, for your own, change) what an authorized app may do. */
  updateHubConnection(id: string, body: HubConnectionPatch): Promise<HubConnection>;
  /** The org's live agent sessions (T8), most recently seen first. */
  listAgentSessions(): Promise<AgentSession[]>;
  /** One session at any age (the session page); a member reads only their own agents' sessions. */
  getAgentSession(id: string): Promise<AgentSession>;
  /** What Locksmith knows about each agent: whose it is, its client, where and how much it is used. */
  listAgentProfiles(): Promise<AgentProfileList>;
  /** Revoke one session: the gateway refuses its tokens within 10 seconds. */
  revokeAgentSession(id: string): Promise<void>;
  /**
   * Blocks an agent for a preset length, until a time (`until`, ISO, at most a year away) or until unblocked: its live
   * sessions end and the gateway refuses its every call within 10 seconds; it keeps its sign-in.
   */
  blockAgent(agentId: string, end: { duration: "1h" | "24h" | "indefinite" } | { until: string }): Promise<AgentBlock>;
  /** Ends an agent's block now. */
  unblockAgent(agentId: string): Promise<AgentBlock>;
  /** Puts limits on every call the agent relays, or takes them off with `null`. */
  setAgentLimits(agentId: string, limits: Limits | null): Promise<Agent>;
  /** Agents' calls that wait, or waited, for a person's yes, newest first, every page (at most `max`). */
  listAgentApprovals(filter?: { state?: AgentApproval["state"]; max?: number }): Promise<AgentApproval[]>;
  /** Lets a held call through: once (`call`), or calls to its method, host and path for `minutes` (`rule`). */
  approveAgentApproval(
    approvalId: string,
    choice: { scope: "call" } | { scope: "rule"; minutes: number },
    note?: string,
  ): Promise<AgentApproval>;
  /** Refuses a held call. */
  denyAgentApproval(approvalId: string, note?: string): Promise<AgentApproval>;
  /**
   * Requests for access the caller may see, newest first, every page (at most `max`): their own and their agents'
   * (`me`), those that wait for their answer (`approval`), or both and the rest they may see.
   */
  listAccessRequests(filter?: {
    for?: "me" | "approval";
    /** Only those that wait for an answer, or only those that do not any more. */
    waiting?: boolean;
    max?: number;
  }): Promise<AccessRequest[]>;
  getAccessRequest(requestId: string): Promise<AccessRequest>;
  /** Asks for access for the caller. Asking again for what already waits answers the same request. */
  askForAccess(request: NewAccessRequest): Promise<AccessRequest>;
  /** Sends an agent's request on, for its user, to those who may answer it. */
  sendAccessRequest(requestId: string): Promise<AccessRequest>;
  /** Approves a request, for the time asked for or less, or denies it. */
  answerAccessRequest(requestId: string, answer: AccessAnswer): Promise<AccessRequest>;
  /** Takes a request back before it is answered. */
  withdrawAccessRequest(requestId: string): Promise<AccessRequest>;
  /** Asks for more time for access that a request gave: a new request, which somebody answers. */
  askForMoreTime(requestId: string, more: { minutes: number; reason: string }): Promise<AccessRequest>;
  /** Ends the access a request gave now. */
  endRequestedAccess(requestId: string): Promise<AccessRequest>;
  /** Revoke every live session; returns how many. Agents keep their grants. */
  revokeAllAgentSessions(): Promise<number>;
  /** Whether every agent of the org is paused. */
  getAgentPause(): Promise<boolean>;
  /** Pause or resume every agent of the org. */
  setAgentPause(paused: boolean): Promise<boolean>;
  /** The holds on the workspace now; empty when nothing is held. */
  /** How long an MCP client's agent sign-in lasts in this workspace, counted from the sign-in. */
  getAgentSignIn(): Promise<AgentSignIn>;
  /** Pick the agent sign-in length (30, 60, 90, 180 or 365 days; owners and admins). Applies to the next sign-in. */
  setAgentSignIn(days: number): Promise<AgentSignIn>;
  /** Whether every member's desktop app keeps agent hooks on. */
  getAgentHooks(): Promise<AgentHooks>;
  /** Keep agent hooks on for every member, or leave it to each of them (owners and admins). */
  setAgentHooks(required: boolean): Promise<AgentHooks>;
  listHolds(): Promise<WorkspaceHold[]>;
  /** Place or change an admin hold (`admin.*` keys only, owners and admins); returns the live holds. */
  placeHold(key: string, hold: { stops: string[]; reason: string }): Promise<WorkspaceHold[]>;
  /** Lift an admin hold (`admin.*` keys only, owners and admins). */
  liftHold(key: string): Promise<void>;
  /** Whether a newer Locksmith release is out, as a self-hosted server last read it (owners and admins). */
  getInstallUpdate(): Promise<InstallUpdate>;
  /**
   * One page of the API process's recent log events, newest first (`diagnostics.export`: owners and admins, on a
   * self-hosted install). Pass the previous page's `next` as `cursor`.
   */
  listDiagnosticLogs(opts?: {
    cursor?: string | null;
    limit?: number;
    filter?: DiagnosticLogFilter;
  }): Promise<DiagnosticLogPage>;
  /** Every recent log event the filter finds, oldest first, as a file; the server records the export in the ledger. */
  exportDiagnosticLogs(format: DiagnosticExportFormat, filter?: DiagnosticLogFilter): Promise<DiagnosticExport>;
  /** The caller's notifications, newest first (the server brings them up to date first). */
  listNotifications(opts?: { unread?: boolean }): Promise<NotificationPage>;
  /** Mark one of the caller's notifications read, or all of them when no id is given. */
  markNotificationsRead(id?: string): Promise<void>;
  /** The announcements the signed-in user sees in this workspace (by its plan), and how many are new to them. */
  listAnnouncements(): Promise<AnnouncementList>;
  /** Mark every announcement published until now as seen by the signed-in user; answers when. */
  markAnnouncementsSeen(): Promise<string>;
  /** The org's notification rules (owners and admins). */
  getNotificationRules(): Promise<NotificationRule[]>;
  /** Switch the listed rules; the rest keep their state. */
  setNotificationRules(rules: NotificationRule[]): Promise<NotificationRule[]>;
  getNotificationChannels(): Promise<NotificationChannels>;
  /** Email alerts on or off for the whole org. */
  setEmailAlerts(enabled: boolean): Promise<NotificationChannels>;
  /** Send the caller a test email: `unavailable` when this deployment sends no email. */
  sendTestEmail(): Promise<"queued" | "unavailable">;
  /** The organization's icon as an image data URL, or null when it has none. */
  getOrgIcon(): Promise<string | null>;
  /** Set the icon (owners and admins), or clear it with null. */
  setOrgIcon(icon: string | null): Promise<string | null>;
  /** The signed-in user's profile: email (read-only), display name, picture and how they signed in. */
  getMe(): Promise<Me>;
  /** Change the display name, or go back to the sign-in provider's with null. The email cannot be changed. */
  setDisplayName(name: string | null): Promise<Me>;
  /** Save the browser's IANA time zone (`Asia/Jerusalem`), which emails show times in, or go back to GMT with null. */
  setTimeZone(timeZone: string | null): Promise<Me>;
  /** Set the signed-in user's picture (an image data URL), or remove it with null. */
  setMyAvatar(avatar: string | null): Promise<Me>;
  /** Set a project's picture (project admins), or remove it with null. */
  setProjectAvatar(projectId: string, avatar: string | null): Promise<Project>;
}

/** The diagnostics filters as query values: lists joined with commas, empty ones left out. */
export function diagnosticQuery(filter: DiagnosticLogFilter): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(filter))
    if (Array.isArray(v) ? v.length : v) out[k] = Array.isArray(v) ? v.join(",") : String(v);
  return out;
}

/**
 * Requests in flight at once, over every client on the page. The cloud API runs on Lambda, where each open request
 * takes one of the account's few runs; opening the console asks for more than that together.
 */
const MAX_IN_FLIGHT = 6;
/** Waits before asking again when the platform had no free run, in milliseconds. */
const BUSY_WAITS = [250, 500, 1000, 2000];

let inFlight = 0;
const queue: (() => void)[] = [];

/** Runs `fn` once one of the `MAX_IN_FLIGHT` slots is free, first come, first served. */
async function withSlot<T>(fn: () => Promise<T>): Promise<T> {
  // A finished request hands its slot to the next in the queue, so `inFlight` does not change then.
  if (inFlight >= MAX_IN_FLIGHT) await new Promise<void>((free) => queue.push(free));
  else inFlight++;
  try {
    return await fn();
  } finally {
    const next = queue.shift();
    if (next) next();
    else inFlight--;
  }
}

/**
 * True for a 429 from the platform in front of the API: the API never saw the request, so sending it again is safe
 * for any method. The API's own refusals are problem documents, and those stand.
 */
const refusedBeforeApi = (res: Response) =>
  res.status === 429 && !res.headers.get("content-type")?.startsWith("application/problem+json");

/** `send`, in a slot, and again after a short wait (with jitter) while the platform has no free run. */
const sendWhenFree = (send: () => Promise<Response>) =>
  withSlot(async () => {
    let res = await send();
    for (const wait of BUSY_WAITS) {
      if (!refusedBeforeApi(res)) break;
      await new Promise((r) => setTimeout(r, wait * (0.5 + Math.random() / 2)));
      res = await send();
    }
    return res;
  });

/** How a client signed in by the console's session cookie behaves (see `createClient`). */
export interface CookieSession {
  /** Called when the API answers 401: the session ended. */
  onUnauthorized?: () => void;
}

/**
 * `getToken` supplies the human bearer token (read per request, so a renewed token is used).
 * With a token the dev org header is not sent: the control plane takes the person from the token,
 * and `orgId`, when not empty, is sent as `X-Locksmith-Org` to choose one of their organizations.
 * `cookie` is the same for a console signed in by its session cookie (same origin only): the browser
 * sends the cookie, and no token or dev header goes with it.
 */
export function createClient(
  orgId: string,
  baseUrl = "",
  getToken?: () => string | undefined,
  cookie?: CookieSession,
): Client {
  // openapi-fetch builds a Request, which needs an absolute URL: use a placeholder origin for a
  // relative base and strip it again, so the app still fetches `/v1/...` on its own origin.
  const origin = "http://relative.invalid";
  const c = createLocksmith({
    baseUrl: baseUrl || origin,
    token: () => getToken?.(),
    // Read the global at call time; never cache a response in the browser.
    fetch: async (input) => {
      const r = input as Request; // openapi-fetch always passes a Request
      const body = (await r.text()) || undefined;
      const res = await sendWhenFree(() =>
        globalThis.fetch(baseUrl ? r.url : r.url.slice(origin.length), {
          method: r.method,
          headers: Object.fromEntries(r.headers),
          body,
          signal: r.signal,
          cache: "no-store",
        }),
      );
      if (cookie && res.status === 401) cookie.onUnauthorized?.();
      return res;
    },
  });
  c.use({
    onRequest({ request }) {
      // With a token the control plane knows the person; `orgId` then names which of their
      // organizations to act in (it checks the membership), and none means the one they last opened.
      if (!cookie && !getToken?.()) request.headers.set("x-locksmith-dev-org", orgId);
      else if (orgId) request.headers.set("x-locksmith-org", orgId);
      return request;
    },
  });

  // Convert the SDK's error into the ApiError the apps already handle.
  async function run<T>(p: Promise<{ data?: T; error?: unknown; response: Response }>): Promise<T> {
    const r = await p;
    if (r.response.ok && r.response.status === 204) return undefined as T;
    try {
      return unwrap(r);
    } catch (e) {
      if (e instanceof LocksmithError) throw new ApiError(e.status, e.message, e.problem.type, e.problem);
      throw e;
    }
  }

  async function all<T>(page: (cursor: string | null) => Promise<{ items: T[]; next?: string | null }>): Promise<T[]> {
    const out: T[] = [];
    for await (const p of paginate(page)) out.push(...p.items);
    return out;
  }

  const q = (cursor: string | null) => (cursor ? { cursor } : {});
  // The path org of a rename or delete must be the org the request is bound to.
  const inOrg = (org_id: string) => ({ "x-locksmith-org": org_id });
  return {
    listAgents: () => all((cursor) => run(c.GET("/v1/agents", { params: { query: q(cursor) } }))),
    createAgent: (body) => run(c.POST("/v1/agents", { body })),
    deleteAgent: (agent_id) => run(c.DELETE("/v1/agents/{agent_id}", { params: { path: { agent_id } } })),
    rotateEnrollment: (agent_id) =>
      run(
        c.POST("/v1/agents/{agent_id}/enrollment-secret", {
          params: { path: { agent_id } },
        }),
      ),
    listGrants: (agent_id) =>
      all((cursor) =>
        run(
          c.GET("/v1/agents/{agent_id}/grants", {
            params: { path: { agent_id }, query: q(cursor) },
          }),
        ),
      ),
    listAllGrants: () => all((cursor) => run(c.GET("/v1/agent-grants", { params: { query: q(cursor) } }))),
    createGrant: (agent_id, body) =>
      run(
        c.POST("/v1/agents/{agent_id}/grants", {
          params: { path: { agent_id } },
          body,
        }),
      ),
    revokeGrant: (agent_id, grant_id) =>
      run(
        c.DELETE("/v1/agents/{agent_id}/grants/{grant_id}", {
          params: { path: { agent_id, grant_id } },
        }),
      ),
    listAuditEvents: ({ cursor, limit, filter = {} } = {}) => {
      const f: Record<string, string> = {};
      for (const [k, v] of Object.entries(filter))
        if (Array.isArray(v) ? v.length : v) f[k] = Array.isArray(v) ? v.join(",") : String(v);
      return run(
        c.GET("/v1/audit/events", {
          params: {
            query: { ...f, ...(limit ? { limit } : {}), ...q(cursor ?? null) },
          },
        }),
      );
    },
    auditStatus: () => run(c.GET("/v1/audit/status")),
    getOrg: (org_id) => run(c.GET("/v1/orgs/{org_id}", { params: { path: { org_id } } })),
    createOrg: (name) => run(c.POST("/v1/orgs", { body: { name } })),
    renameOrg: (org_id, name) =>
      run(
        c.PATCH("/v1/orgs/{org_id}", {
          params: { path: { org_id } },
          body: { name },
          headers: inOrg(org_id),
        }),
      ),
    deleteOrg: (org_id) =>
      run(
        c.DELETE("/v1/orgs/{org_id}", {
          params: { path: { org_id } },
          headers: inOrg(org_id),
        }),
      ),
    listOrgs: () => all((cursor) => run(c.GET("/v1/orgs", { params: { query: q(cursor) } }))),
    send: <T>(method: "GET" | "POST" | "PUT" | "PATCH" | "DELETE", path: `/v1/${string}`, body?: unknown) => {
      // The paths are not in the generated types, so call openapi-fetch untyped; its middleware still applies.
      const call = c[method] as unknown as (
        p: string,
        init: { body?: unknown },
      ) => Promise<{ data?: T; error?: unknown; response: Response }>;
      return run<T>(call(path, body === undefined ? {} : { body }));
    },
    openLiveStream: async (signal) => {
      const headers: Record<string, string> = { accept: "text/event-stream" };
      const token = getToken?.();
      if (token) headers.authorization = `Bearer ${token}`;
      if (orgId) headers["x-locksmith-org"] = orgId;
      const res = await globalThis.fetch(`${baseUrl}/v1/live/stream`, {
        headers,
        signal,
        cache: "no-store",
      });
      if (cookie && res.status === 401) cookie.onUnauthorized?.();
      return res;
    },
    listMembers: () => all((cursor) => run(c.GET("/v1/orgs/current/members", { params: { query: q(cursor) } }))),
    getMember: (user_id) =>
      run(
        c.GET("/v1/orgs/current/members/{user_id}", {
          params: { path: { user_id } },
        }),
      ),
    setMemberRole: (user_id, role) =>
      run(
        c.PATCH("/v1/orgs/current/members/{user_id}", {
          params: { path: { user_id } },
          body: { role },
        }),
      ),
    removeMember: (user_id) =>
      run(
        c.DELETE("/v1/orgs/current/members/{user_id}", {
          params: { path: { user_id } },
        }),
      ),
    blockMemberAgents: (user_id, end) =>
      run(
        c.PUT("/v1/orgs/current/members/{user_id}/agent-block", {
          params: { path: { user_id } },
          body: end,
        }),
      ),
    unblockMemberAgents: (user_id) =>
      run(
        c.DELETE("/v1/orgs/current/members/{user_id}/agent-block", {
          params: { path: { user_id } },
        }),
      ),
    createInvite: (email, role, access) =>
      run(
        c.POST("/v1/orgs/current/invites", {
          body: { email, role, ...access },
        }),
      ),
    listInvites: () => all((cursor) => run(c.GET("/v1/orgs/current/invites", { params: { query: q(cursor) } }))),
    findInviteCandidates: (text) =>
      run(
        c.GET("/v1/orgs/current/invite-candidates", {
          params: { query: { q: text } },
        }),
      ),
    revokeInvite: (invite_id) =>
      run(
        c.DELETE("/v1/orgs/current/invites/{invite_id}", {
          params: { path: { invite_id } },
        }),
      ),
    acceptInvite: (token) => run(c.POST("/v1/invites/accept", { body: { token } })),
    listProjects: () => all((cursor) => run(c.GET("/v1/projects", { params: { query: q(cursor) } }))),
    createProject: (body) => run(c.POST("/v1/projects", { body })),
    updateProject: (project_id, body) =>
      run(
        c.PATCH("/v1/projects/{project_id}", {
          params: { path: { project_id } },
          body,
        }),
      ),
    deleteProject: (project_id) =>
      run(
        c.DELETE("/v1/projects/{project_id}", {
          params: { path: { project_id }, query: { delete_secrets: true } },
        }),
      ),
    listAllEnvironments: () => all((cursor) => run(c.GET("/v1/environments", { params: { query: q(cursor) } }))),
    listEnvironments: (project_id) =>
      all((cursor) =>
        run(
          c.GET("/v1/projects/{project_id}/environments", {
            params: { path: { project_id }, query: q(cursor) },
          }),
        ),
      ),
    createEnvironment: (project_id, body) =>
      run(
        c.POST("/v1/projects/{project_id}/environments", {
          params: { path: { project_id } },
          body,
        }),
      ),
    updateEnvironment: (project_id, environment_id, body) =>
      run(
        c.PATCH("/v1/projects/{project_id}/environments/{environment_id}", {
          params: { path: { project_id, environment_id } },
          body,
        }),
      ),
    getEnvironmentComparison: (project_id) =>
      run(
        c.GET("/v1/projects/{project_id}/comparison", {
          params: { path: { project_id } },
        }),
      ),
    updateEnvironmentComparison: (project_id, environment_id, body) =>
      run(
        c.PATCH("/v1/projects/{project_id}/environments/{environment_id}/comparison", {
          params: { path: { project_id, environment_id } },
          body,
        }),
      ),
    deleteEnvironment: (project_id, environment_id) =>
      run(
        c.DELETE("/v1/projects/{project_id}/environments/{environment_id}", {
          params: {
            path: { project_id, environment_id },
            query: { delete_secrets: true },
          },
        }),
      ),
    projectRoles: () => run(c.GET("/v1/orgs/current/project-roles")),
    myPermissions: () => run(c.GET("/v1/orgs/current/permissions")),
    entitlements: () => run(c.GET("/v1/entitlements")),
    flags: () => run(c.GET("/v1/flags")),
    listDefaultEnvironments: async () => (await run(c.GET("/v1/orgs/current/default-environments"))).items,
    listPolicies: async () => (await run(c.GET("/v1/policies"))).items,
    setPolicy: (key, enabled) =>
      run(
        c.PUT("/v1/policies/{key}", {
          params: { path: { key } },
          body: { enabled },
        }),
      ),
    listProductionAccess: (project_id) =>
      run(
        c.GET("/v1/projects/{project_id}/production-access", {
          params: { path: { project_id } },
        }),
      ),
    giveProductionAccess: (project_id, body) =>
      run(
        c.POST("/v1/projects/{project_id}/production-access", {
          params: { path: { project_id } },
          body,
        }),
      ),
    removeProductionAccess: (project_id, access_id) =>
      run(
        c.DELETE("/v1/projects/{project_id}/production-access/{access_id}", {
          params: { path: { project_id, access_id } },
        }),
      ),
    listAccessGrants: (filter) =>
      all((cursor) =>
        run(
          c.GET("/v1/access-grants", {
            params: { query: { ...filter, ...q(cursor) } },
          }),
        ),
      ),
    giveAccessGrant: (body) => run(c.POST("/v1/access-grants", { body })),
    changeAccessGrant: (grant_id, body) =>
      run(
        c.PATCH("/v1/access-grants/{grant_id}", {
          params: { path: { grant_id } },
          body,
        }),
      ),
    removeAccessGrant: (grant_id) =>
      run(
        c.DELETE("/v1/access-grants/{grant_id}", {
          params: { path: { grant_id } },
        }),
      ),
    giveGrants: (body) => run(c.POST("/v1/grants", { body })),
    listAgentScopeGrants: async (agent_id) =>
      (
        await run(
          c.GET("/v1/agent-scope-grants", {
            params: { query: agent_id ? { agent_id } : {} },
          }),
        )
      ).items,
    revokeAgentScopeGrant: async (grant_id) => {
      await run(
        c.DELETE("/v1/agent-scope-grants/{grant_id}", {
          params: { path: { grant_id } },
        }),
      );
    },
    listShares: async (project_id) =>
      (
        await run(
          c.GET("/v1/shares", {
            params: { query: project_id ? { project_id } : {} },
          }),
        )
      ).items,
    createShare: (body) => run(c.POST("/v1/shares", { body })),
    revokeShare: async (share_id) => {
      await run(c.DELETE("/v1/shares/{share_id}", { params: { path: { share_id } } }));
    },
    checkShare: async (lookup) => {
      await run(c.POST("/v1/shares/check", { body: { lookup } }));
    },
    openShare: (lookup) => run(c.POST("/v1/shares/open", { body: { lookup } })),
    listKubernetesClusters: async (project_id) =>
      (
        await run(
          c.GET("/v1/kubernetes-clusters", {
            params: { query: { project_id } },
          }),
        )
      ).items,
    createKubernetesCluster: (body) => run(c.POST("/v1/kubernetes-clusters", { body })),
    removeKubernetesCluster: async (cluster_id) => {
      await run(
        c.DELETE("/v1/kubernetes-clusters/{cluster_id}", {
          params: { path: { cluster_id } },
        }),
      );
    },
    listServiceAccounts: () => all((cursor) => run(c.GET("/v1/service-accounts", { params: { query: q(cursor) } }))),
    createServiceAccount: (name) => run(c.POST("/v1/service-accounts", { body: { name } })),
    renameServiceAccount: (service_account_id, name) =>
      run(
        c.PATCH("/v1/service-accounts/{service_account_id}", {
          params: { path: { service_account_id } },
          body: { name },
        }),
      ),
    setServiceAccountPaused: (service_account_id, paused) => {
      const at = { params: { path: { service_account_id } } };
      return run(
        paused
          ? c.PUT("/v1/service-accounts/{service_account_id}/pause", at)
          : c.DELETE("/v1/service-accounts/{service_account_id}/pause", at),
      );
    },
    deleteServiceAccount: async (service_account_id) => {
      await run(
        c.DELETE("/v1/service-accounts/{service_account_id}", {
          params: { path: { service_account_id } },
        }),
      );
    },
    listServiceAccountTrusts: async (service_account_id) =>
      (
        await run(
          c.GET("/v1/service-accounts/{service_account_id}/trusts", {
            params: { path: { service_account_id } },
          }),
        )
      ).items,
    createServiceAccountTrust: (service_account_id, body) =>
      run(
        c.POST("/v1/service-accounts/{service_account_id}/trusts", {
          params: { path: { service_account_id } },
          body,
        }),
      ),
    deleteServiceAccountTrust: async (service_account_id, trust_id) => {
      await run(
        c.DELETE("/v1/service-accounts/{service_account_id}/trusts/{trust_id}", {
          params: { path: { service_account_id, trust_id } },
        }),
      );
    },
    listServiceAccountGrants: async (service_account_id) =>
      (
        await run(
          c.GET("/v1/service-accounts/{service_account_id}/grants", {
            params: { path: { service_account_id } },
          }),
        )
      ).items,
    giveServiceAccountGrant: (service_account_id, body) =>
      run(
        c.POST("/v1/service-accounts/{service_account_id}/grants", {
          params: { path: { service_account_id } },
          body,
        }),
      ),
    removeServiceAccountGrant: async (service_account_id, grant_id) => {
      await run(
        c.DELETE("/v1/service-accounts/{service_account_id}/grants/{grant_id}", {
          params: { path: { service_account_id, grant_id } },
        }),
      );
    },
    listIntegrationProviders: async () => (await run(c.GET("/v1/integrations/providers"))).items,
    listConnections: async (project_id) =>
      (
        await run(
          c.GET("/v1/projects/{project_id}/connections", {
            params: { path: { project_id } },
          }),
        )
      ).items,
    listWorkspaceConnections: async () => (await run(c.GET("/v1/connections"))).items,
    getWorkspaceSealKey: () => run(c.GET("/v1/integrations/seal-key")),
    getProjectIntegrationSealKey: (project_id) =>
      run(
        c.GET("/v1/projects/{project_id}/integration-seal-key", {
          params: { path: { project_id } },
        }),
      ),
    createWorkspaceIntegrationCredential: async (body) =>
      (await run(c.POST("/v1/integrations/credentials", { body }))).credential_ref,
    startWorkspaceOAuthFlow: (provider) => run(c.POST("/v1/integrations/oauth-flows", { body: { provider } })),
    createConnection: (body) => run(c.POST("/v1/connections", { body })),
    updateConnection: (connection_id, body) =>
      run(
        c.PATCH("/v1/connections/{connection_id}", {
          params: { path: { connection_id } },
          body,
        }),
      ),
    connectionOptions: async (connection_id, field, repository) =>
      (
        await run(
          c.GET("/v1/connections/{connection_id}/options/{field}", {
            params: {
              path: { connection_id, field },
              query: repository ? { repository } : {},
            },
          }),
        )
      ).items,
    checkConnection: (connection_id) =>
      run(
        c.POST("/v1/connections/{connection_id}/check", {
          params: { path: { connection_id } },
        }),
      ),
    shareConnection: (connection_id, project_ids, all_projects) =>
      run(
        c.PUT("/v1/connections/{connection_id}/projects", {
          params: { path: { connection_id } },
          body: all_projects === undefined ? { project_ids } : { project_ids, all_projects },
        }),
      ),
    listOAuthApps: async () => (await run(c.GET("/v1/integrations/oauth-apps"))).providers,
    startOAuthFlow: (project_id, provider) =>
      run(
        c.POST("/v1/projects/{project_id}/oauth-flows", {
          params: { path: { project_id } },
          body: { provider },
        }),
      ),
    getOAuthFlow: (flow_id) =>
      run(
        c.GET("/v1/integrations/oauth-flows/{flow_id}", {
          params: { path: { flow_id } },
        }),
      ),
    getAwsRole: () => run(c.GET("/v1/integrations/aws-role")),
    getGcpServiceAccount: () => run(c.GET("/v1/integrations/gcp-service-account")),
    getGithubApp: () => run(c.GET("/v1/integrations/github-app")),
    startGithubAppSetup: (organization) =>
      run(
        c.POST("/v1/integrations/github-app/setups", {
          body: organization ? { organization } : {},
        }),
      ),
    createIntegrationCredential: async (project_id, body) =>
      (
        await run(
          c.POST("/v1/projects/{project_id}/integration-credentials", {
            params: { path: { project_id } },
            body,
          }),
        )
      ).credential_ref,
    deleteConnection: async (connection_id) => {
      await run(
        c.DELETE("/v1/connections/{connection_id}", {
          params: { path: { connection_id } },
        }),
      );
    },
    listSyncs: async (project_id) =>
      (
        await run(
          c.GET("/v1/projects/{project_id}/syncs", {
            params: { path: { project_id } },
          }),
        )
      ).items,
    createSync: (body) => run(c.POST("/v1/syncs", { body })),
    updateSync: (sync_id, body) => run(c.PATCH("/v1/syncs/{sync_id}", { params: { path: { sync_id } }, body })),
    deleteSync: async (sync_id, removeKeys) => {
      await run(
        c.DELETE("/v1/syncs/{sync_id}", {
          params: {
            path: { sync_id },
            query: removeKeys ? { remove_keys: true } : {},
          },
        }),
      );
    },
    runSync: (sync_id) => run(c.POST("/v1/syncs/{sync_id}/run", { params: { path: { sync_id } } })),
    importSync: (sync_id, overwrite) =>
      run(
        c.POST("/v1/syncs/{sync_id}/import", {
          params: { path: { sync_id } },
          body: { overwrite },
        }),
      ),
    listKmsKeys: async (project_id) =>
      (
        await run(
          c.GET("/v1/projects/{project_id}/kms/keys", {
            params: { path: { project_id } },
          }),
        )
      ).items,
    createKmsKey: (body) => run(c.POST("/v1/kms/keys", { body })),
    getKmsKey: (key_id) => run(c.GET("/v1/kms/keys/{key_id}", { params: { path: { key_id } } })),
    updateKmsKey: (key_id, body) =>
      run(
        c.PATCH("/v1/kms/keys/{key_id}", {
          params: { path: { key_id } },
          body,
        }),
      ),
    rotateKmsKey: (key_id) =>
      run(
        c.POST("/v1/kms/keys/{key_id}/rotate", {
          params: { path: { key_id } },
        }),
      ),
    getKmsDefaults: () => run(c.GET("/v1/kms/defaults")),
    setKmsDefaults: (body) => run(c.PUT("/v1/kms/defaults", { body })),
    scheduleKmsKeyDeletion: (key_id, waiting_days) =>
      run(
        c.POST("/v1/kms/keys/{key_id}/deletion", {
          params: { path: { key_id } },
          body: waiting_days === undefined ? {} : { waiting_days },
        }),
      ),
    cancelKmsKeyDeletion: (key_id) =>
      run(
        c.DELETE("/v1/kms/keys/{key_id}/deletion", {
          params: { path: { key_id } },
        }),
      ),
    getKmsPublicKey: (key_id, version) =>
      run(
        c.GET("/v1/kms/keys/{key_id}/public-key", {
          params: {
            path: { key_id },
            query: version === undefined ? {} : { version },
          },
        }),
      ),
    listKmsKeyVersions: async (key_id) =>
      (
        await run(
          c.GET("/v1/kms/keys/{key_id}/versions", {
            params: { path: { key_id } },
          }),
        )
      ).items,
    listKmsGrants: async (key_id) =>
      (
        await run(
          c.GET("/v1/kms/keys/{key_id}/grants", {
            params: { path: { key_id } },
          }),
        )
      ).items,
    createKmsGrant: (key_id, body) =>
      run(
        c.POST("/v1/kms/keys/{key_id}/grants", {
          params: { path: { key_id } },
          body,
        }),
      ),
    updateKmsGrant: (key_id, grant_id, body) =>
      run(
        c.PATCH("/v1/kms/keys/{key_id}/grants/{grant_id}", {
          params: { path: { key_id, grant_id } },
          body,
        }),
      ),
    deleteKmsGrant: async (key_id, grant_id) => {
      await run(
        c.DELETE("/v1/kms/keys/{key_id}/grants/{grant_id}", {
          params: { path: { key_id, grant_id } },
        }),
      );
    },
    setSecretRestricted: async (project_id, environment_id, secret_id, restricted) => {
      await run(
        c.PUT("/v1/projects/{project_id}/environments/{environment_id}/secrets/{secret_id}/restricted", {
          params: { path: { project_id, environment_id, secret_id } },
          body: { restricted },
        }),
      );
    },
    setEnvironmentRestricted: async (project_id, environment_id, restricted) => {
      await run(
        c.PUT("/v1/projects/{project_id}/environments/{environment_id}/restricted", {
          params: { path: { project_id, environment_id } },
          body: { restricted },
        }),
      );
    },
    setDefaultEnvironments: async (items) =>
      (await run(c.PUT("/v1/orgs/current/default-environments", { body: { items } }))).items,
    listAllSecrets: () => all((cursor) => run(c.GET("/v1/secrets", { params: { query: q(cursor) } }))),
    listSecrets: (project_id, environment_id) =>
      all((cursor) =>
        run(
          c.GET("/v1/projects/{project_id}/environments/{environment_id}/secrets", {
            params: {
              path: { project_id, environment_id },
              query: q(cursor),
            },
          }),
        ),
      ),
    getSecret: (project_id, environment_id, secret_id) =>
      run(
        c.GET("/v1/projects/{project_id}/environments/{environment_id}/secrets/{secret_id}", {
          params: { path: { project_id, environment_id, secret_id } },
        }),
      ),
    getSecretAwsRole: (project_id, environment_id, secret_id) =>
      run(
        c.GET("/v1/projects/{project_id}/environments/{environment_id}/secrets/{secret_id}/aws-role", {
          params: { path: { project_id, environment_id, secret_id } },
        }),
      ),
    testSecretAwsRole: (project_id, environment_id, secret_id, body) =>
      run(
        c.POST("/v1/projects/{project_id}/environments/{environment_id}/secrets/{secret_id}/aws-role/test", {
          params: { path: { project_id, environment_id, secret_id } },
          body,
        }),
      ),
    getSecretGcpAccess: (project_id, environment_id, secret_id) =>
      run(
        c.GET("/v1/projects/{project_id}/environments/{environment_id}/secrets/{secret_id}/gcp-access", {
          params: { path: { project_id, environment_id, secret_id } },
        }),
      ),
    testSecretGcpAccess: (project_id, environment_id, secret_id, body) =>
      run(
        c.POST("/v1/projects/{project_id}/environments/{environment_id}/secrets/{secret_id}/gcp-access/test", {
          params: { path: { project_id, environment_id, secret_id } },
          body,
        }),
      ),
    listSecretVersions: async (project_id, environment_id, secret_id) =>
      (
        await run(
          c.GET("/v1/projects/{project_id}/environments/{environment_id}/secrets/{secret_id}/versions", {
            params: { path: { project_id, environment_id, secret_id } },
          }),
        )
      ).items,
    restoreSecretVersion: (project_id, environment_id, secret_id, version) =>
      run(
        c.POST(
          "/v1/projects/{project_id}/environments/{environment_id}/secrets/{secret_id}/versions/{version}/restore",
          {
            params: {
              path: { project_id, environment_id, secret_id, version },
            },
          },
        ),
      ),
    createSecret: (project_id, environment_id, body) =>
      run(
        c.POST("/v1/projects/{project_id}/environments/{environment_id}/secrets", {
          params: { path: { project_id, environment_id } },
          body,
        }),
      ),
    deleteSecret: (project_id, environment_id, secret_id) =>
      run(
        c.DELETE("/v1/projects/{project_id}/environments/{environment_id}/secrets/{secret_id}", {
          params: { path: { project_id, environment_id, secret_id } },
        }),
      ),
    listSecretUsages: async (project_id, environment_id, secret_id) =>
      (
        await run(
          c.GET("/v1/projects/{project_id}/environments/{environment_id}/secrets/{secret_id}/usages", {
            params: { path: { project_id, environment_id, secret_id } },
          }),
        )
      ).items,
    getSealKey: (project_id, environment_id) =>
      run(
        c.GET("/v1/projects/{project_id}/environments/{environment_id}/seal-key", {
          params: { path: { project_id, environment_id } },
        }),
      ),
    createSealedVersion: (project_id, environment_id, secret_id, body) =>
      run(
        c.POST("/v1/projects/{project_id}/environments/{environment_id}/secrets/{secret_id}/sealed-versions", {
          params: { path: { project_id, environment_id, secret_id } },
          body,
        }),
      ),
    listMcpTools: async () => (await run(c.GET("/v1/mcp/tools"))).items,
    listWorkloadIdentities: () =>
      all((cursor) => run(c.GET("/v1/workload-identities", { params: { query: q(cursor) } }))),
    createWorkloadIdentity: (body) => run(c.POST("/v1/workload-identities", { body })),
    deleteWorkloadIdentity: (id) => run(c.DELETE("/v1/workload-identities/{id}", { params: { path: { id } } })),
    setMcpTool: (layer, tool, enabled) =>
      run(
        c.PUT("/v1/mcp/tools/{layer}/{tool}", {
          params: { path: { layer, tool } },
          body: { enabled },
        }),
      ),
    listBindings: async () => (await run(c.GET("/v1/bindings"))).items,
    listGatewayBindings: async () =>
      (await all((cursor) => run(c.GET("/v1/gateway-bindings", { params: { query: q(cursor) } })))).sort((a, b) =>
        a.name.localeCompare(b.name),
      ),
    createGatewayBinding: (body) => run(c.POST("/v1/gateway-bindings", { body })),
    replaceGatewayBinding: (binding_id, body) =>
      run(
        c.PUT("/v1/gateway-bindings/{binding_id}", {
          params: { path: { binding_id } },
          body,
        }),
      ),
    deleteGatewayBinding: async (binding_id) => {
      await run(
        c.DELETE("/v1/gateway-bindings/{binding_id}", {
          params: { path: { binding_id } },
        }),
      );
    },
    testGatewayBinding: (binding_id) =>
      run(
        c.POST("/v1/gateway-bindings/{binding_id}/test", {
          params: { path: { binding_id } },
        }),
      ),
    listMcpClients: () => all((cursor) => run(c.GET("/v1/mcp/clients", { params: { query: q(cursor) } }))),
    listMcpCatalog: async () => (await run(c.GET("/v1/mcp-catalog"))).items,
    listMcpRegistry: (search, cursor) =>
      run(
        c.GET("/v1/mcp-registry", {
          params: {
            query: {
              ...(search ? { search } : {}),
              ...(cursor ? { cursor } : {}),
            },
          },
        }),
      ),
    listScanSources: async () => (await run(c.GET("/v1/scan/sources"))).items,
    createScanSource: (name) => run(c.POST("/v1/scan/sources", { body: { name } })),
    deleteScanSource: async (source_id) => {
      await run(
        c.DELETE("/v1/scan/sources/{source_id}", {
          params: { path: { source_id } },
        }),
      );
    },
    listScanFindings: (query) => run(c.GET("/v1/scan/findings", { params: { query } })),
    getScanFinding: (finding_id) =>
      run(
        c.GET("/v1/scan/findings/{finding_id}", {
          params: { path: { finding_id } },
        }),
      ),
    decideScanFinding: (finding_id, body) =>
      run(
        c.PATCH("/v1/scan/findings/{finding_id}", {
          params: { path: { finding_id } },
          body,
        }),
      ),
    getScanSettings: () => run(c.GET("/v1/scan/settings")),
    setScanSettings: (body) => run(c.PUT("/v1/scan/settings", { body })),
    listMcpServers: async () => (await run(c.GET("/v1/mcp-servers"))).items,
    getMcpServer: (server_id) =>
      run(
        c.GET("/v1/mcp-servers/{server_id}", {
          params: { path: { server_id } },
        }),
      ),
    createMcpServer: (body) => run(c.POST("/v1/mcp-servers", { body })),
    updateMcpServer: (server_id, body) =>
      run(
        c.PATCH("/v1/mcp-servers/{server_id}", {
          params: { path: { server_id } },
          body,
        }),
      ),
    checkMcpServerConnection: (server_id) =>
      run(
        c.POST("/v1/mcp-servers/{server_id}/connection-check", {
          params: { path: { server_id } },
        }),
      ),
    probeMcpServer: (url) => run(c.POST("/v1/mcp-servers/probe", { body: { url } })),
    setMcpServerIcon: (server_id, icon) =>
      run(
        c.PUT("/v1/mcp-servers/{server_id}/icon", {
          params: { path: { server_id } },
          body: { icon },
        }),
      ),
    deleteMcpServer: async (server_id) => {
      await run(
        c.DELETE("/v1/mcp-servers/{server_id}", {
          params: { path: { server_id } },
        }),
      );
    },
    startMcpSignIn: (body) => run(c.POST("/v1/mcp-servers/oauth-flows", { body })),
    listMcpAccounts: (server_id) =>
      run(
        c.GET("/v1/mcp-servers/{server_id}/accounts", {
          params: { path: { server_id } },
        }),
      ),
    startMcpAccountSignIn: (server_id, body) =>
      run(
        c.POST("/v1/mcp-servers/{server_id}/accounts/oauth-flows", {
          params: { path: { server_id } },
          body,
        }),
      ),
    updateMcpAccount: (server_id, account_id, body) =>
      run(
        c.PATCH("/v1/mcp-servers/{server_id}/accounts/{account_id}", {
          params: { path: { server_id, account_id } },
          body,
        }),
      ),
    deleteMcpAccount: async (server_id, account_id) => {
      await run(
        c.DELETE("/v1/mcp-servers/{server_id}/accounts/{account_id}", {
          params: { path: { server_id, account_id } },
        }),
      );
    },
    setMcpAgentAccount: async (server_id, agent_id, account_id) => {
      await run(
        c.PUT("/v1/mcp-servers/{server_id}/agents/{agent_id}/account", {
          params: { path: { server_id, agent_id } },
          body: { account_id },
        }),
      );
    },
    listMcpServerTools: async (server_id) =>
      (
        await run(
          c.GET("/v1/mcp-servers/{server_id}/tools", {
            params: { path: { server_id } },
          }),
        )
      ).items,
    reviewMcpTool: (server_id, tool, risk) =>
      run(
        c.PUT("/v1/mcp-servers/{server_id}/tools/{tool}/risk", {
          params: { path: { server_id, tool } },
          body: { risk },
        }),
      ),
    listMcpRules: async (server_id) =>
      (
        await run(
          c.GET("/v1/mcp-servers/{server_id}/rules", {
            params: { path: { server_id } },
          }),
        )
      ).items,
    createMcpRule: (server_id, body) =>
      run(
        c.POST("/v1/mcp-servers/{server_id}/rules", {
          params: { path: { server_id } },
          body,
        }),
      ),
    deleteMcpRule: async (server_id, rule_id) => {
      await run(
        c.DELETE("/v1/mcp-servers/{server_id}/rules/{rule_id}", {
          params: { path: { server_id, rule_id } },
        }),
      );
    },
    checkMcpAccess: async (server_id, agent_id) =>
      (await run(
        c.GET("/v1/mcp-servers/{server_id}/check", {
          params: { path: { server_id }, query: { agent_id } },
        }),
      )) as McpAccessCheck,
    previewMcpAccess: (server_id, body) =>
      run(
        c.POST("/v1/mcp-servers/{server_id}/access-preview", {
          params: { path: { server_id } },
          body,
        }),
      ),
    getAgentMcpAccess: (agent_id) =>
      run(
        c.GET("/v1/mcp-access/agents/{agent_id}", {
          params: { path: { agent_id } },
        }),
      ),
    getMcpAccessMap: ({ projectId, mine } = {}) =>
      run(
        c.GET("/v1/mcp-access/map", {
          params: {
            query: {
              ...(projectId ? { project_id: projectId } : {}),
              ...(mine ? { mine: true } : {}),
            },
          },
        }),
      ),
    listMcpRulesNaming: async ({ projectId, mine }) =>
      (
        await run(
          c.GET("/v1/mcp-rules", {
            params: {
              query: {
                ...(projectId ? { project_id: projectId } : {}),
                ...(mine ? { mine: true } : {}),
              },
            },
          }),
        )
      ).items,
    revokeMcpClient: (client_row_id) =>
      run(
        c.POST("/v1/mcp/clients/{client_row_id}/revoke", {
          params: { path: { client_row_id } },
        }),
      ),
    listHubConnections: async () => (await run(c.GET("/v1/mcp/connections"))).items,
    updateHubConnection: (connection_id, body) =>
      run(
        c.PATCH("/v1/mcp/connections/{connection_id}", {
          params: { path: { connection_id } },
          body,
        }),
      ),
    listAgentSessions: async () => (await run(c.GET("/v1/agent-sessions"))).items,
    getAgentSession: (session_id) =>
      run(
        c.GET("/v1/agent-sessions/{session_id}", {
          params: { path: { session_id } },
        }),
      ),
    listAgentProfiles: async () => {
      const items: AgentProfileList["items"] = [];
      let network = false;
      for await (const p of paginate((cursor) => run(c.GET("/v1/agent-profiles", { params: { query: q(cursor) } })))) {
        items.push(...p.items);
        network = p.network;
      }
      return { items, network };
    },
    revokeAgentSession: async (session_id) => {
      await run(
        c.POST("/v1/agent-sessions/{session_id}/revoke", {
          params: { path: { session_id } },
        }),
      );
    },
    blockAgent: (agent_id, end) =>
      run(
        c.PUT("/v1/agents/{agent_id}/block", {
          params: { path: { agent_id } },
          body: end,
        }),
      ),
    unblockAgent: (agent_id) =>
      run(
        c.DELETE("/v1/agents/{agent_id}/block", {
          params: { path: { agent_id } },
        }),
      ),
    setAgentLimits: (agent_id, limits) =>
      run(
        c.PUT("/v1/agents/{agent_id}/limits", {
          params: { path: { agent_id } },
          body: { limits },
        }),
      ),
    listAgentApprovals: async (filter = {}) => {
      const out: AgentApproval[] = [];
      const max = filter.max ?? 500;
      let cursor: string | undefined;
      do {
        const page = await run(
          c.GET("/v1/agent-approvals", {
            params: {
              query: {
                ...(filter.state ? { state: filter.state } : {}),
                limit: 100,
                cursor,
              },
            },
          }),
        );
        out.push(...page.items);
        cursor = page.next ?? undefined;
      } while (cursor && out.length < max);
      return out.slice(0, max);
    },
    approveAgentApproval: (approval_id, choice, note) =>
      run(
        c.POST("/v1/agent-approvals/{approval_id}/approve", {
          params: { path: { approval_id } },
          body: { ...choice, ...(note ? { note } : {}) },
        }),
      ),
    denyAgentApproval: (approval_id, note) =>
      run(
        c.POST("/v1/agent-approvals/{approval_id}/deny", {
          params: { path: { approval_id } },
          body: note ? { note } : {},
        }),
      ),
    listAccessRequests: async ({ max = 500, ...filter } = {}) => {
      const out: AccessRequest[] = [];
      let cursor: string | undefined;
      do {
        const page = await run(
          c.GET("/v1/access-requests", {
            params: { query: { ...filter, limit: Math.min(max, 100), cursor } },
          }),
        );
        out.push(...page.items);
        cursor = page.next ?? undefined;
      } while (cursor && out.length < max);
      return out.slice(0, max);
    },
    getAccessRequest: (request_id) =>
      run(
        c.GET("/v1/access-requests/{request_id}", {
          params: { path: { request_id } },
        }),
      ),
    askForAccess: (body) => run(c.POST("/v1/access-requests", { body })),
    sendAccessRequest: (request_id) =>
      run(
        c.POST("/v1/access-requests/{request_id}/send", {
          params: { path: { request_id } },
        }),
      ),
    answerAccessRequest: (request_id, body) =>
      run(
        c.POST("/v1/access-requests/{request_id}/decision", {
          params: { path: { request_id } },
          body,
        }),
      ),
    withdrawAccessRequest: (request_id) =>
      run(
        c.POST("/v1/access-requests/{request_id}/withdraw", {
          params: { path: { request_id } },
        }),
      ),
    askForMoreTime: (request_id, body) =>
      run(
        c.POST("/v1/access-requests/{request_id}/extend", {
          params: { path: { request_id } },
          body,
        }),
      ),
    endRequestedAccess: (request_id) =>
      run(
        c.POST("/v1/access-requests/{request_id}/end", {
          params: { path: { request_id } },
        }),
      ),
    revokeAllAgentSessions: async () => (await run(c.POST("/v1/agent-sessions/revoke-all"))).revoked,
    getAgentPause: async () => (await run(c.GET("/v1/orgs/current/agent-pause"))).paused,
    setAgentPause: async (paused) => (await run(c.PUT("/v1/orgs/current/agent-pause", { body: { paused } }))).paused,
    getAgentHooks: () => run(c.GET("/v1/orgs/current/agent-hooks")),
    setAgentHooks: (required) => run(c.PUT("/v1/orgs/current/agent-hooks", { body: { required } })),
    getAgentSignIn: () => run(c.GET("/v1/orgs/current/agent-sign-in")),
    setAgentSignIn: (days) => run(c.PUT("/v1/orgs/current/agent-sign-in", { body: { days } })),
    listHolds: async () => (await run(c.GET("/v1/orgs/current/holds"))).items,
    placeHold: async (key, hold) =>
      (
        await run(
          c.PUT("/v1/orgs/current/holds/{key}", {
            params: { path: { key } },
            body: hold,
          }),
        )
      ).items,
    liftHold: async (key) => {
      await run(c.DELETE("/v1/orgs/current/holds/{key}", { params: { path: { key } } }));
    },
    getInstallUpdate: () => run(c.GET("/v1/install/update")),
    listDiagnosticLogs: ({ cursor, limit, filter = {} } = {}) =>
      run(
        c.GET("/v1/admin/diagnostics/logs", {
          params: {
            query: {
              ...diagnosticQuery(filter),
              ...(limit ? { limit } : {}),
              ...q(cursor ?? null),
            },
          },
        }),
      ),
    exportDiagnosticLogs: async (format, filter = {}) => {
      const r = await c.GET("/v1/admin/diagnostics/logs/export", {
        params: { query: { ...diagnosticQuery(filter), format } },
        parseAs: "text",
      });
      const text = await run(Promise.resolve(r));
      const disposition = r.response.headers.get("content-disposition") ?? "";
      const name = /filename="([^"]+)"/.exec(disposition)?.[1] ?? `locksmith-logs.${format === "csv" ? "csv" : "json"}`;
      return {
        name,
        type: r.response.headers.get("content-type") ?? "text/plain",
        text: text ?? "",
      };
    },
    listNotifications: (opts) =>
      run(
        c.GET("/v1/notifications", {
          params: { query: opts?.unread ? { unread: "true" } : {} },
        }),
      ),
    markNotificationsRead: async (id) => {
      if (id) await run(c.POST("/v1/notifications/{id}/read", { params: { path: { id } } }));
      else await run(c.POST("/v1/notifications/read-all"));
    },
    listAnnouncements: () => run(c.GET("/v1/announcements")),
    markAnnouncementsSeen: async () => (await run(c.POST("/v1/announcements/seen"))).seen_at,
    getNotificationRules: async () => (await run(c.GET("/v1/notification-rules"))).rules,
    setNotificationRules: async (rules) => (await run(c.PUT("/v1/notification-rules", { body: { rules } }))).rules,
    getNotificationChannels: () => run(c.GET("/v1/notification-channels")),
    setEmailAlerts: (enabled) => run(c.PUT("/v1/notification-channels", { body: { email: { enabled } } })),
    sendTestEmail: async () => (await run(c.POST("/v1/notification-channels/test"))).state,
    getOrgIcon: async () => (await run(c.GET("/v1/orgs/current/icon"))).icon,
    setOrgIcon: async (icon) => (await run(c.PUT("/v1/orgs/current/icon", { body: { icon } }))).icon,
    getMe: () => run(c.GET("/v1/me")),
    setDisplayName: (display_name) => run(c.PATCH("/v1/me", { body: { display_name } })),
    setTimeZone: (time_zone) => run(c.PATCH("/v1/me", { body: { time_zone } })),
    setMyAvatar: (avatar) =>
      avatar === null ? run(c.DELETE("/v1/me/avatar")) : run(c.PUT("/v1/me/avatar", { body: { avatar } })),
    setProjectAvatar: (project_id, avatar) =>
      run(
        c.PUT("/v1/projects/{project_id}/avatar", {
          params: { path: { project_id } },
          body: { avatar },
        }),
      ),
  };
}
