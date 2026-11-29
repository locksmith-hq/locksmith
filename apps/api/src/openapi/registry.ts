import { Member } from "../orgs/members.schemas.js";
import { NewOrg, Org, OrgListItem, OrgParams } from "../orgs/orgs.schemas.js";
import {
  Environment,
  EnvironmentParams,
  NewEnvironment,
  NewProject,
  Paged,
  PageQuerySchema,
  Patch,
  Project,
  ProjectParams,
} from "../projects/projects.schemas.js";
import { AuditEventSchema, AuditStatusSchema } from "../audit/audit.schemas.js";
import {
  NewWorkloadIdentity,
  WorkloadIdentityParams,
  WorkloadIdentitySchema,
} from "../workload-identities/workload-identities.schemas.js";
import { NewSecret, Secret, SecretParams, SecretVersionListSchema } from "../secrets/secrets.schemas.js";
import {
  connectionList,
  grantIdParams,
  grantList,
  grantSummary,
  newGrant,
  providerList,
} from "../domains/oauth-connections/schemas.js";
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
    body: Patch,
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

/** OAuth connections and grants (c1-oauth-connections): Nest-only paths, held to `openapi.nest.json`. */
const oauthRoutes: RouteDef[] = [
  defineRoute({ method: "GET", path: "/v1/oauth/providers", responses: { 200: providerList, ...E(401, 403) } }),
  defineRoute({
    method: "GET",
    path: "/v1/oauth/connections",
    responses: { 200: connectionList, ...E(401, 403) },
  }),
  defineRoute({
    method: "GET",
    path: "/v1/oauth/connection-grants",
    responses: { 200: grantList, ...E(401, 403) },
  }),
  defineRoute({
    method: "POST",
    path: "/v1/oauth/connection-grants",
    body: newGrant,
    responses: { 201: grantSummary, ...E(400, 401, 403, 404, 409, 503) },
  }),
  defineRoute({
    method: "DELETE",
    path: "/v1/oauth/connection-grants/{id}",
    params: grantIdParams,
    responses: { 204: null, ...E(401, 403, 404, 503) },
  }),
];
routes.push(...oauthRoutes);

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
