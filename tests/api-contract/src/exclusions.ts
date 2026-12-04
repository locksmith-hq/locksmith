// Paths with no scenario yet, each with the reason it is excluded. A scenario file that covers a
// path must delete its row here: the coverage test fails on a row that is already covered.
const NEST_ONLY =
  "Nest-only read (T6): the Rust service has no such route to compare; covered by apps/api members.test.ts";
const NEST_ONLY_WRITE =
  "Nest-only write (T6): the Rust service has no such route to compare; covered by apps/api member-actions.test.ts";
const NEST_ONLY_ORG =
  "Nest-only write (T6): the Rust service has no such route to compare; covered by apps/api org-actions.test.ts";
const NEST_ONLY_SEAL =
  "Nest-only (T7): the Rust service has no such route to compare; covered by apps/api sealed.test.ts";
const NEST_ONLY_DEFAULTS =
  "Nest-only: the Rust service has no default-environments route to compare; covered by apps/api projects.test.ts";
const NEST_ONLY_SESSIONS =
  "Nest-only (T8): the Rust service has no sessions or pause route to compare; covered by apps/api sessions.test.ts";
const NEST_ONLY_NOTIFY =
  "Nest-only (N1): the Rust service has no notification route to compare; covered by apps/api notifications tests";
const NEST_ONLY_ICON =
  "Nest-only (workspace icon): the Rust service has no icon route to compare; covered by apps/api org-actions.test.ts";
const NEST_ONLY_PROJECT_ROLES =
  "Nest-only (project roles seam): the Rust service has no such route to compare; covered by apps/api projects.test.ts";
const NEST_ONLY_BINDINGS =
  "Nest-only (GW-1, GW-2): the Rust service has no gateway-bindings route to compare; covered by apps/api gateway-bindings.test.ts";
const NEST_ONLY_OAUTH =
  "Nest-only (c1-connect-agent): the Rust service has no OAuth authorization server to compare; covered by apps/api oauth.test.ts";
export const EXCLUDED: Record<string, string> = {
  "GET /.well-known/oauth-authorization-server/v1/oauth": NEST_ONLY_OAUTH,
  "GET /.well-known/openid-configuration/v1/oauth": NEST_ONLY_OAUTH,
  "GET /v1/oauth/.well-known/oauth-authorization-server": NEST_ONLY_OAUTH,
  "GET /v1/oauth/.well-known/openid-configuration": NEST_ONLY_OAUTH,
  "GET /v1/oauth/jwks.json": NEST_ONLY_OAUTH,
  "POST /v1/oauth/authorize": NEST_ONLY_OAUTH,
  "POST /v1/oauth/register": NEST_ONLY_OAUTH,
  "POST /v1/oauth/token": NEST_ONLY_OAUTH,
  "GET /v1/gateway-bindings": NEST_ONLY_BINDINGS,
  "POST /v1/gateway-bindings": NEST_ONLY_BINDINGS,
  "PUT /v1/gateway-bindings/{binding_id}": NEST_ONLY_BINDINGS,
  "DELETE /v1/gateway-bindings/{binding_id}": NEST_ONLY_BINDINGS,
  "GET /internal/v1/gateway/org-bindings": NEST_ONLY_BINDINGS,
  "POST /internal/v1/gateway/org-bindings/pin": NEST_ONLY_BINDINGS,
  "GET /v1/orgs/current/project-roles": NEST_ONLY_PROJECT_ROLES,
  "GET /v1/orgs/current/icon": NEST_ONLY_ICON,
  "PUT /v1/orgs/current/icon": NEST_ONLY_ICON,
  "POST /internal/v1/audit/agent-refusals":
    "Gateway-only (T8): a service-token route the console never calls; covered by services/control-plane tests/audit.rs",
  "GET /v1/notifications": NEST_ONLY_NOTIFY,
  "POST /v1/notifications/{id}/read": NEST_ONLY_NOTIFY,
  "POST /v1/notifications/read-all": NEST_ONLY_NOTIFY,
  "GET /v1/notification-rules": NEST_ONLY_NOTIFY,
  "PUT /v1/notification-rules": NEST_ONLY_NOTIFY,
  "GET /v1/notification-channels": NEST_ONLY_NOTIFY,
  "PUT /v1/notification-channels": NEST_ONLY_NOTIFY,
  "POST /v1/notification-channels/test": NEST_ONLY_NOTIFY,
  "GET /v1/agent-sessions": NEST_ONLY_SESSIONS,
  "POST /v1/agent-sessions/{session_id}/revoke": NEST_ONLY_SESSIONS,
  "POST /v1/agent-sessions/revoke-all": NEST_ONLY_SESSIONS,
  "GET /v1/orgs/current/agent-pause": NEST_ONLY_SESSIONS,
  "PUT /v1/orgs/current/agent-pause": NEST_ONLY_SESSIONS,
  "GET /v1/orgs/current/default-environments": NEST_ONLY_DEFAULTS,
  "PUT /v1/orgs/current/default-environments": NEST_ONLY_DEFAULTS,
  "GET /v1/orgs": NEST_ONLY,
  "GET /v1/orgs/current/members": NEST_ONLY,
  "PATCH /v1/orgs/current/members/{user_id}": NEST_ONLY_WRITE,
  "DELETE /v1/orgs/current/members/{user_id}": NEST_ONLY_WRITE,
  "POST /v1/orgs/current/invites": NEST_ONLY_WRITE,
  "GET /v1/orgs/current/invites": NEST_ONLY_WRITE,
  "DELETE /v1/orgs/current/invites/{invite_id}": NEST_ONLY_WRITE,
  "POST /v1/invites/accept": NEST_ONLY_WRITE,
  "PATCH /v1/orgs/{org_id}": NEST_ONLY_ORG,
  "DELETE /v1/orgs/{org_id}": NEST_ONLY_ORG,
  "GET /v1/projects/{project_id}/environments/{environment_id}/seal-key": NEST_ONLY_SEAL,
  "POST /v1/projects/{project_id}/environments/{environment_id}/secrets/{secret_id}/sealed-versions": NEST_ONLY_SEAL,
};
