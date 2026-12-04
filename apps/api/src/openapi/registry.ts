import {
  AcceptedInvite,
  AcceptInvite,
  Invite,
  InviteCreated,
  InviteParams,
  Member,
  MemberParams,
  NewInvite,
  PatchMember,
} from "../orgs/members.schemas.js";
import { NewOrg, NewOrgIcon, Org, OrgIcon, OrgListItem, OrgParams } from "../orgs/orgs.schemas.js";
import {
  DefaultEnvironments,
  Environment,
  EnvironmentParams,
  EnvironmentPatch,
  NewDefaultEnvironments,
  NewEnvironment,
  NewProject,
  Paged,
  PageQuerySchema,
  Patch,
  Project,
  ProjectParams,
  ProjectRoles,
} from "../projects/projects.schemas.js";
import { AuditEventSchema, AuditStatusSchema } from "../audit/audit.schemas.js";
import {
  NewWorkloadIdentity,
  WorkloadIdentityParams,
  WorkloadIdentitySchema,
} from "../workload-identities/workload-identities.schemas.js";
import { NewSealedVersion, SealKey, SealKeyParams } from "../secrets/sealed.schemas.js";
import { NewSecret, Secret, SecretParams, SecretVersion, SecretVersionListSchema } from "../secrets/secrets.schemas.js";
import {
  AgentPause,
  AgentSessionList,
  AgentSessionParams,
  NewAgentPause,
  RevokedSessions,
} from "../sessions/sessions.schemas.js";
import {
  NewNotificationChannels,
  NotificationChannels,
  NotificationPage,
  NotificationParams,
  NotificationQuery,
  NotificationRules,
  NotificationTestResult,
} from "../notifications/notifications.schemas.js";
import {
  GatewayBinding,
  GatewayBindingList,
  GatewayBindingParams,
  GatewayBindingUpdate,
  NewGatewayBinding,
  OrgBindingsDocument,
  PinnedBinding,
  PinRequest,
} from "../gateway-bindings/gateway-bindings.schemas.js";
import {
  AuthorizeRequest,
  AuthorizeResult,
  ClientRegistration,
  Jwks,
  OAuthMetadata,
  RegisteredClient,
  TokenRequest,
  TokenResult,
} from "../agents/oauth.schemas.js";
import { defineRoute, type RouteDef } from "./build.js";

/**
 * Every operation implemented by the Nest API, described with zod. Add a route here in the same change
 * that flips its path to `nest` in `apps/api/route-table.json`; `openapi.contract.test.ts` then holds the
 * generated operation to the frozen `services/control-plane/openapi.json`, or to `openapi.nest.json` for an
 * operation the Rust service never had (NC-1).
 */
export const routes: RouteDef[] = [
  defineRoute({
    method: "POST",
    path: "/v1/orgs",
    body: NewOrg,
    responses: { 201: Org, 400: null, 401: null, 403: null, 503: null },
  }),
  defineRoute({
    method: "GET",
    path: "/v1/orgs/current",
    responses: { 200: Org, 401: null, 403: null, 404: null, 503: null },
  }),
  defineRoute({
    method: "GET",
    path: "/v1/orgs/{org_id}",
    params: OrgParams,
    responses: { 200: Org, 401: null, 403: null, 404: null, 503: null },
  }),
];

const E = (...c: number[]) => Object.fromEntries(c.map((s) => [s, null]));
const envPath = "/v1/projects/{project_id}/environments";
const projectRoutes: RouteDef[] = [
  defineRoute({
    method: "GET",
    path: "/v1/projects",
    query: PageQuerySchema,
    responses: { 200: Paged(Project), ...E(400, 401, 403, 404, 503) },
  }),
  defineRoute({
    method: "POST",
    path: "/v1/projects",
    body: NewProject,
    responses: { 201: Project, ...E(400, 401, 403, 409, 503) },
  }),
  defineRoute({
    method: "GET",
    path: "/v1/projects/{project_id}",
    params: ProjectParams,
    responses: { 200: Project, ...E(401, 403, 404, 503) },
  }),
  defineRoute({
    method: "PATCH",
    path: "/v1/projects/{project_id}",
    params: ProjectParams,
    body: Patch,
    responses: { 200: Project, ...E(400, 401, 403, 404, 409, 503) },
  }),
  defineRoute({
    method: "DELETE",
    path: "/v1/projects/{project_id}",
    params: ProjectParams,
    responses: { 204: null, ...E(401, 403, 404, 409, 503) },
  }),
  defineRoute({
    method: "GET",
    path: envPath,
    params: ProjectParams,
    query: PageQuerySchema,
    responses: { 200: Paged(Environment), ...E(400, 401, 403, 404, 503) },
  }),
  defineRoute({
    method: "POST",
    path: envPath,
    params: ProjectParams,
    body: NewEnvironment,
    responses: { 201: Environment, ...E(400, 401, 403, 404, 409, 503) },
  }),
  defineRoute({
    method: "GET",
    path: `${envPath}/{environment_id}`,
    params: EnvironmentParams,
    responses: { 200: Environment, ...E(401, 403, 404, 503) },
  }),
  defineRoute({
    method: "PATCH",
    path: `${envPath}/{environment_id}`,
    params: EnvironmentParams,
    body: EnvironmentPatch,
    responses: { 200: Environment, ...E(400, 401, 403, 404, 409, 503) },
  }),
  defineRoute({
    method: "DELETE",
    path: `${envPath}/{environment_id}`,
    params: EnvironmentParams,
    responses: { 204: null, ...E(401, 403, 404, 409, 503) },
  }),
];
routes.push(...projectRoutes);

// The environments a new project starts with (Doppler's "Default Environments"): Nest-only (NC-1).
routes.push(
  defineRoute({
    method: "GET",
    path: "/v1/orgs/current/default-environments",
    responses: { 200: DefaultEnvironments, ...E(401, 403, 503) },
  }),
  defineRoute({
    method: "PUT",
    path: "/v1/orgs/current/default-environments",
    body: NewDefaultEnvironments,
    responses: { 200: DefaultEnvironments, ...E(400, 401, 403, 503) },
  }),
);

// The caller's own project roles (groups and project roles seam): Nest-only (NC-1).
routes.push(
  defineRoute({
    method: "GET",
    path: "/v1/orgs/current/project-roles",
    responses: { 200: ProjectRoles, ...E(401, 403, 503) },
  }),
);

// The workspace's icon: Nest-only (NC-1).
routes.push(
  defineRoute({
    method: "GET",
    path: "/v1/orgs/current/icon",
    responses: { 200: OrgIcon, ...E(401, 403, 503) },
  }),
  defineRoute({
    method: "PUT",
    path: "/v1/orgs/current/icon",
    body: NewOrgIcon,
    responses: { 200: OrgIcon, ...E(400, 401, 403, 503) },
  }),
);

// T6 read routes: Nest-only (NC-1), so they are emitted to `openapi.nest.json`.
routes.push(
  defineRoute({
    method: "GET",
    path: "/v1/orgs",
    query: PageQuerySchema,
    responses: { 200: Paged(OrgListItem), ...E(400, 401, 403, 503) },
  }),
  defineRoute({
    method: "GET",
    path: "/v1/orgs/current/members",
    query: PageQuerySchema,
    responses: { 200: Paged(Member), ...E(400, 401, 403, 503) },
  }),
);

// T6 rename and delete of the bound org: Nest-only too. (A signed-in create is the frozen `POST /v1/orgs`.)
routes.push(
  defineRoute({
    method: "PATCH",
    path: "/v1/orgs/{org_id}",
    params: OrgParams,
    body: NewOrg,
    responses: { 200: Org, ...E(400, 401, 403, 404, 503) },
  }),
  defineRoute({
    method: "DELETE",
    path: "/v1/orgs/{org_id}",
    params: OrgParams,
    responses: { 204: null, ...E(401, 403, 404, 409, 503) },
  }),
);

// T6 member management and invites: Nest-only too.
const memberPath = "/v1/orgs/current/members/{user_id}";
const invitesPath = "/v1/orgs/current/invites";
routes.push(
  defineRoute({
    method: "PATCH",
    path: memberPath,
    params: MemberParams,
    body: PatchMember,
    responses: { 200: Member, ...E(400, 401, 403, 404, 409, 503) },
  }),
  defineRoute({
    method: "DELETE",
    path: memberPath,
    params: MemberParams,
    responses: { 204: null, ...E(401, 403, 404, 409, 503) },
  }),
  defineRoute({
    method: "POST",
    path: invitesPath,
    body: NewInvite,
    responses: { 201: InviteCreated, ...E(400, 401, 403, 503) },
  }),
  defineRoute({
    method: "GET",
    path: invitesPath,
    query: PageQuerySchema,
    responses: { 200: Paged(Invite), ...E(400, 401, 403, 503) },
  }),
  defineRoute({
    method: "DELETE",
    path: `${invitesPath}/{invite_id}`,
    params: InviteParams,
    responses: { 204: null, ...E(401, 403, 404, 503) },
  }),
  defineRoute({
    method: "POST",
    path: "/v1/invites/accept",
    body: AcceptInvite,
    responses: { 200: AcceptedInvite, ...E(400, 401, 403, 404, 503) },
  }),
);

// t7 browser-sealed writes: Nest-only (the Rust control plane has no core client to provision seal keys).
routes.push(
  defineRoute({
    method: "GET",
    path: `${envPath}/{environment_id}/seal-key`,
    params: SealKeyParams,
    responses: { 200: SealKey, ...E(401, 403, 404, 503) },
  }),
  defineRoute({
    method: "POST",
    path: `${envPath}/{environment_id}/secrets/{secret_id}/sealed-versions`,
    params: SecretParams,
    body: NewSealedVersion,
    responses: { 201: SecretVersion, ...E(400, 401, 403, 404, 409, 503) },
  }),
);

// T8 live agent sessions, revoke and the org-wide pause: Nest-only (NC-1).
routes.push(
  defineRoute({
    method: "GET",
    path: "/v1/agent-sessions",
    responses: { 200: AgentSessionList, ...E(401, 403, 503) },
  }),
  defineRoute({
    method: "POST",
    path: "/v1/agent-sessions/{session_id}/revoke",
    params: AgentSessionParams,
    responses: { 204: null, ...E(401, 403, 404, 503) },
  }),
  defineRoute({
    method: "POST",
    path: "/v1/agent-sessions/revoke-all",
    responses: { 200: RevokedSessions, ...E(401, 403, 503) },
  }),
  defineRoute({
    method: "GET",
    path: "/v1/orgs/current/agent-pause",
    responses: { 200: AgentPause, ...E(401, 403, 503) },
  }),
  defineRoute({
    method: "PUT",
    path: "/v1/orgs/current/agent-pause",
    body: NewAgentPause,
    responses: { 200: AgentPause, ...E(400, 401, 403, 503) },
  }),
);

// GW-1 gateway bindings as org data, and the shared gateway's read of them. Nest-only (NC-1, AR-2).
routes.push(
  defineRoute({
    method: "GET",
    path: "/v1/gateway-bindings",
    responses: { 200: GatewayBindingList, ...E(401, 403, 503) },
  }),
  defineRoute({
    method: "POST",
    path: "/v1/gateway-bindings",
    body: NewGatewayBinding,
    responses: { 201: GatewayBinding, ...E(400, 401, 403, 409, 503) },
  }),
  defineRoute({
    method: "PUT",
    path: "/v1/gateway-bindings/{binding_id}",
    params: GatewayBindingParams,
    body: GatewayBindingUpdate,
    responses: { 200: GatewayBinding, ...E(400, 401, 403, 404, 409, 503) },
  }),
  defineRoute({
    method: "DELETE",
    path: "/v1/gateway-bindings/{binding_id}",
    params: GatewayBindingParams,
    responses: { 204: null, ...E(401, 403, 404, 503) },
  }),
  defineRoute({
    method: "GET",
    path: "/internal/v1/gateway/org-bindings",
    responses: { 200: OrgBindingsDocument, ...E(401, 503) },
  }),
  defineRoute({
    method: "POST",
    path: "/internal/v1/gateway/org-bindings/pin",
    body: PinRequest,
    responses: { 200: PinnedBinding, ...E(400, 401, 409, 503) },
  }),
);

// c1-connect-agent: the agent sign-in for MCP clients (OAuth 2.1 authorization server). Nest-only (NC-1).
routes.push(
  ...[
    "/v1/oauth/.well-known/oauth-authorization-server",
    "/v1/oauth/.well-known/openid-configuration",
    "/.well-known/oauth-authorization-server/v1/oauth",
    "/.well-known/openid-configuration/v1/oauth",
  ].map((path) => defineRoute({ method: "GET", path, responses: { 200: OAuthMetadata, ...E(404) } })),
  defineRoute({
    method: "POST",
    path: "/v1/oauth/register",
    body: ClientRegistration,
    responses: { 201: RegisteredClient, ...E(400, 404) },
  }),
  defineRoute({
    method: "POST",
    path: "/v1/oauth/authorize",
    body: AuthorizeRequest,
    responses: { 200: AuthorizeResult, ...E(400, 401, 404, 503) },
  }),
  defineRoute({
    method: "POST",
    path: "/v1/oauth/token",
    body: TokenRequest,
    responses: { 200: TokenResult, ...E(400, 404, 503) },
  }),
  defineRoute({ method: "GET", path: "/v1/oauth/jwks.json", responses: { 200: Jwks, ...E(503) } }),
);

// N1 notifications: the inbox, rules and channels. Nest-only (NC-1).
routes.push(
  defineRoute({
    method: "GET",
    path: "/v1/notifications",
    query: NotificationQuery,
    responses: { 200: NotificationPage, ...E(400, 401, 403, 503) },
  }),
  defineRoute({
    method: "POST",
    path: "/v1/notifications/{id}/read",
    params: NotificationParams,
    responses: { 204: null, ...E(401, 403, 404, 503) },
  }),
  defineRoute({
    method: "POST",
    path: "/v1/notifications/read-all",
    responses: { 204: null, ...E(401, 403, 503) },
  }),
  defineRoute({
    method: "GET",
    path: "/v1/notification-rules",
    responses: { 200: NotificationRules, ...E(401, 403, 503) },
  }),
  defineRoute({
    method: "PUT",
    path: "/v1/notification-rules",
    body: NotificationRules,
    responses: { 200: NotificationRules, ...E(400, 401, 403, 422, 503) },
  }),
  defineRoute({
    method: "GET",
    path: "/v1/notification-channels",
    responses: { 200: NotificationChannels, ...E(401, 403, 503) },
  }),
  defineRoute({
    method: "PUT",
    path: "/v1/notification-channels",
    body: NewNotificationChannels,
    responses: { 200: NotificationChannels, ...E(400, 401, 403, 503) },
  }),
  defineRoute({
    method: "POST",
    path: "/v1/notification-channels/test",
    responses: { 200: NotificationTestResult, ...E(401, 403, 503) },
  }),
);

/**
 * Workload identity routes (task 6.5 slice). NOT yet in `routes`: the route table still marks them `rust` until
 * a contract diff against the Rust service has been run. Their shape is held to the frozen openapi.json by
 * `workload-identities.contract.test.ts`. On the flip, push them onto `routes` and mark the four paths `nest`.
 */
export const workloadIdentityRoutes: RouteDef[] = [
  defineRoute({
    method: "GET",
    path: "/v1/workload-identities",
    query: PageQuerySchema,
    responses: { 200: Paged(WorkloadIdentitySchema), ...E(400, 401, 403, 404, 503) },
  }),
  defineRoute({
    method: "POST",
    path: "/v1/workload-identities",
    body: NewWorkloadIdentity,
    responses: { 201: WorkloadIdentitySchema, ...E(400, 401, 403, 409, 422, 503) },
  }),
  defineRoute({
    method: "GET",
    path: "/v1/workload-identities/{id}",
    params: WorkloadIdentityParams,
    responses: { 200: WorkloadIdentitySchema, ...E(401, 403, 404, 503) },
  }),
  defineRoute({
    method: "DELETE",
    path: "/v1/workload-identities/{id}",
    params: WorkloadIdentityParams,
    responses: { 204: null, ...E(401, 403, 404, 409, 503) },
  }),
];

/** Audit read routes (task 6.5 slice): held to the frozen contract by `audit.contract.test.ts`; not in `routes` until the flip. */
export const auditRoutes: RouteDef[] = [
  defineRoute({
    method: "GET",
    path: "/v1/audit/events",
    query: PageQuerySchema,
    responses: { 200: Paged(AuditEventSchema), ...E(400, 401, 403, 404, 503) },
  }),
  defineRoute({
    method: "GET",
    path: "/v1/audit/status",
    responses: { 200: AuditStatusSchema, ...E(401, 403, 404, 503) },
  }),
];

/**
 * Secret metadata routes (task 6.5 slice): held to the frozen contract by `secrets.contract.test.ts`; not in `routes`
 * until the flip. `POST .../versions` seals a value, so it stays on the Rust core and is not listed here.
 */
const secretsPath = `${envPath}/{environment_id}/secrets`;
export const secretRoutes: RouteDef[] = [
  defineRoute({
    method: "GET",
    path: secretsPath,
    params: EnvironmentParams,
    query: PageQuerySchema,
    responses: { 200: Paged(Secret), ...E(400, 401, 403, 404, 503) },
  }),
  defineRoute({
    method: "POST",
    path: secretsPath,
    params: EnvironmentParams,
    body: NewSecret,
    responses: { 201: Secret, ...E(400, 401, 403, 404, 409, 503) },
  }),
  defineRoute({
    method: "GET",
    path: `${secretsPath}/{secret_id}`,
    params: SecretParams,
    responses: { 200: Secret, ...E(401, 403, 404, 503) },
  }),
  defineRoute({
    method: "PATCH",
    path: `${secretsPath}/{secret_id}`,
    params: SecretParams,
    body: Patch,
    responses: { 200: Secret, ...E(400, 401, 403, 404, 409, 503) },
  }),
  defineRoute({
    method: "DELETE",
    path: `${secretsPath}/{secret_id}`,
    params: SecretParams,
    responses: { 204: null, ...E(401, 403, 404, 409, 503) },
  }),
  defineRoute({
    method: "GET",
    path: `${secretsPath}/{secret_id}/versions`,
    params: SecretParams,
    responses: { 200: SecretVersionListSchema, ...E(401, 403, 404, 503) },
  }),
];
