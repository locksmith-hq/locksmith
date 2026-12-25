import * as seed from "./data";
import { paid } from "./paid";

/**
 * What the viewer may do in the workspace on screen, by permission: the API's own answer
 * (`GET /v1/orgs/current/permissions`), so a page or a button shows for whoever the API would let use it. It only
 * decides what the console draws; the API checks every request again.
 *
 * Ask for the permission a page's API calls need (`services/control-plane/authz.lock` lists them), never for a role.
 */
export type PermissionKey =
  | "workspace.settings"
  | "workspace.delete"
  | "workspace.export"
  | "diagnostics.export"
  | "notifications.manage"
  | "holds.manage"
  | "members.view"
  | "members.invite"
  | "members.remove"
  | "members.roles"
  | "owners.manage"
  | "sign_in.recover"
  | "sign_in.rules"
  | "sign_in.loosen"
  | "policies.manage"
  | "agents.view"
  | "agents.stop"
  | "agents.manage"
  | "mcp.rules"
  | "mcp.servers"
  | "bindings.manage"
  | "connections.manage"
  | "github_app.manage"
  | "service_accounts.manage"
  | "audit.view"
  | "certificates.manage"
  | "scanning.view"
  | "scanning.manage"
  | "api_keys.manage"
  | "projects.all";

/** The ones an admin does not hold. */
const OWNERS_ONLY: ReadonlySet<string> = new Set<PermissionKey>([
  "workspace.delete",
  "owners.manage",
  "sign_in.loosen",
  "policies.manage",
]);

let answered: ReadonlySet<string> | null = null;
let managed: ReadonlySet<string> | null = null;

/** The API's answer for the workspace on screen; `null` when it could not be read. */
export function setPermissions(keys: Iterable<string> | null) {
  answered = keys && new Set(keys);
}

/**
 * Whether the viewer holds `permission`. A paid page names its own the same way. Without the API's answer (sample data,
 * a failed read, `who` another member in the sample's preview) the built-in role decides, as the API would.
 */
export function can(permission: PermissionKey | (string & {}), who: seed.Member | undefined = seed.viewer()): boolean {
  if (answered && who === seed.viewer()) return answered.has(permission);
  return who?.role === "Owner" || (who?.role === "Admin" && !OWNERS_ONLY.has(permission));
}

/** The projects (by name) the viewer is an admin of by a role on that project itself; `null` on sample data. */
export function setManagedProjects(names: Iterable<string> | null) {
  managed = names && new Set(names);
}

/**
 * Whether the viewer manages `project`, as the API decides it for encryption keys and connections: a workspace owner or
 * admin, or an admin of that project. The role every member has on every project in the open build does not count.
 */
export function managesProject(project: string): boolean {
  if (can("projects.all")) return true;
  if (managed) return managed.has(project);
  const email = seed.viewer()?.email;
  return email !== undefined && seed.projectMembers[project]?.[email] === "Admin";
}

let grantOnly: ReadonlySet<string> = new Set();
/** The projects the viewer opens only because single secrets or environments were given to them. */
export function setGrantOnlyProjects(names: Iterable<string>) {
  grantOnly = new Set(names);
}

/**
 * Whether the viewer has no role on `project`, only access to some of its secrets. The API shows them those secrets and
 * nothing else of it (its keys, rotations and who has production access), so a page does not ask for the rest.
 */
export const opensByGrantOnly = (project: string): boolean => grantOnly.has(project);

/**
 * Whether the viewer opens the paid page with this key, by the permission the paid build names for it (`needs` in
 * ./paid.ts). `undefined` when it names none: the place that asks then decides as the open build does.
 */
export function opensPaid(page: string, who: seed.Member | undefined = seed.viewer()): boolean | undefined {
  const needs = paid.needs?.[page];
  return needs === undefined ? undefined : can(needs, who);
}
