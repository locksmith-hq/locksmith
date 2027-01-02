// What the API takes and answers, by the names the apps use.
import type { components, paths } from "@locksmith/sdk";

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
