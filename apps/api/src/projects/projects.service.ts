import { Inject, Injectable } from "@nestjs/common";
import { sql } from "kysely";
import { ProblemException } from "../platform/problem.js";
import { type Page, paged } from "../platform/paging.js";
import { validateName } from "../orgs/orgs.service.js";
import { Entitlements } from "../tenant/entitlements.js";
import { ProjectAccess } from "../tenant/project-access.js";
import { TenantService, type Tx } from "../tenant/tenant.service.js";
import type { DefaultEnvironment, Environment, EnvironmentPatch, Patch, Project } from "./projects.schemas.js";
import { validateDescription, validatePatch } from "./validate.js";

type Row = { id: string; name: string; description: string; created_at: Date; updated_at: Date };
const iso = (d: Date) => new Date(d).toISOString();
const toProject = (r: Row): Project => ({
  id: r.id,
  name: r.name,
  description: r.description,
  created_at: iso(r.created_at),
  updated_at: iso(r.updated_at),
});
const toEnvironment = (r: Row & { project_id: string; production: boolean }): Environment => ({
  id: r.id,
  project_id: r.project_id,
  name: r.name,
  description: r.description,
  production: r.production,
  created_at: iso(r.created_at),
  updated_at: iso(r.updated_at),
});

/**
 * The environments a new project starts with when the workspace has not set its own list (migration 0031 gave them
 * to the projects made before). Doppler's model: the list is copied into a project when it is created.
 */
const FIRST_ENVIRONMENTS: DefaultEnvironment[] = [
  { name: "development", production: false },
  { name: "staging", production: false },
  { name: "production", production: true },
];
const MAX_DEFAULT_ENVIRONMENTS = 20;

const PROJECT_COLS = ["id", "name", "description", "created_at", "updated_at"] as const;
const ENV_COLS = ["id", "project_id", "name", "description", "production", "created_at", "updated_at"] as const;

/**
 * Projects and their environments, in the request's tenant transaction (row-level security scopes every query).
 * Each project route asks `ProjectAccess` first: reading needs `viewer`, changing the project or its environments
 * needs `admin`. In the open build everyone in the workspace is a project admin.
 */
@Injectable()
export class ProjectsService {
  constructor(
    @Inject(TenantService) private readonly tenant: TenantService,
    @Inject(ProjectAccess) private readonly access: ProjectAccess,
    @Inject(Entitlements) private readonly plan: Entitlements,
  ) {}

  private get tx(): Tx {
    return this.tenant.tx();
  }

  async createProject(name: string, description: string): Promise<Project> {
    validateName(name);
    validateDescription(description);
    await this.plan.room("projects");
    const row = await this.tx
      .insertInto("projects")
      .values({ org_id: this.tenant.orgId()!, name, description })
      .returning([...PROJECT_COLS, "org_id"])
      .executeTakeFirstOrThrow();
    // Every project starts with the workspace's environments, in the same transaction, so it can hold a secret at
    // once. One insert, in list order: uuidv7 ids keep that order, which is the order the console shows them in.
    // A workspace whose list is longer than its plan's environments per project (it moved to a smaller plan) gets the
    // first ones; nothing it already has changes.
    const cap = (await this.plan.current()).limits.environments_per_project;
    const envs = (await this.defaultEnvironments()).slice(0, cap === null ? undefined : Math.max(cap, 1));
    await this.tx
      .insertInto("environments")
      .values(envs.map((e) => ({ org_id: row.org_id, project_id: row.id, name: e.name, production: e.production })))
      .execute();
    await this.access.created(row.id);
    return toProject(row);
  }

  async getProject(id: string): Promise<Project> {
    await this.access.require(id, "viewer");
    const row = await this.tx.selectFrom("projects").select(PROJECT_COLS).where("id", "=", id).executeTakeFirst();
    if (!row) throw new ProblemException("not-found");
    return toProject(row);
  }

  async listProjects(page: Page) {
    const visible = await this.access.visible();
    if (visible?.length === 0) return paged([], page);
    let q = this.tx.selectFrom("projects").select(PROJECT_COLS);
    if (visible) q = q.where("id", "in", visible);
    if (page.after) q = q.where("id", ">", page.after);
    const rows = await q
      .orderBy("id")
      .limit(page.limit + 1)
      .execute();
    return paged(rows.map(toProject), page);
  }

  async patchProject(id: string, patch: Patch): Promise<Project> {
    validatePatch(patch);
    await this.access.require(id, "admin");
    const row = await this.tx
      .updateTable("projects")
      .set({
        ...(patch.name != null ? { name: patch.name } : {}),
        ...(patch.description != null ? { description: patch.description } : {}),
        updated_at: sql<Date>`now()`,
      })
      .where("id", "=", id)
      .returning(PROJECT_COLS)
      .executeTakeFirst();
    if (!row) throw new ProblemException("not-found");
    return toProject(row);
  }

  /**
   * The project's empty environments go with it. One that still holds a secret makes it a 409 (parents are
   * RESTRICT-deleted): the filter maps the foreign-key error, and the transaction keeps everything as it was.
   */
  async deleteProject(id: string): Promise<void> {
    await this.access.require(id, "admin");
    await this.tx.deleteFrom("environments").where("project_id", "=", id).execute();
    const res = await this.tx.deleteFrom("projects").where("id", "=", id).executeTakeFirst();
    if (res.numDeletedRows === 0n) throw new ProblemException("not-found");
  }

  private async requireProject(projectId: string): Promise<void> {
    const row = await this.tx.selectFrom("projects").select("id").where("id", "=", projectId).executeTakeFirst();
    if (!row) throw new ProblemException("not-found");
  }

  /** The workspace's list for new projects, or the built-in one when it has not set its own. */
  async defaultEnvironments(): Promise<DefaultEnvironment[]> {
    const rows = await this.tx
      .selectFrom("default_environments")
      .select(["name", "production"])
      .orderBy("position")
      .execute();
    return rows.length ? rows : FIRST_ENVIRONMENTS;
  }

  /**
   * Replaces the workspace's list. Owners and admins only (with the dev org header there is no person, and so no
   * role, as for every dev-auth write). Existing projects keep the environments they have.
   */
  async setDefaultEnvironments(
    items: { name: string; production?: boolean | undefined }[],
  ): Promise<DefaultEnvironment[]> {
    const role = this.tenant.role();
    if (this.tenant.userId() && role !== "owner" && role !== "admin") throw new ProblemException("forbidden");
    if (items.length === 0) throw new ProblemException("validation", "`items` must hold at least one environment");
    if (items.length > MAX_DEFAULT_ENVIRONMENTS)
      throw new ProblemException("validation", `\`items\` must hold at most ${MAX_DEFAULT_ENVIRONMENTS} environments`);
    const list = items.map((i) => ({ name: i.name.trim(), production: i.production ?? false }));
    for (const i of list) validateName(i.name);
    if (new Set(list.map((i) => i.name)).size !== list.length)
      throw new ProblemException("validation", "each environment name must appear once");
    const e = await this.plan.current();
    const cap = e.limits.environments_per_project;
    if (cap !== null && list.length > cap)
      throw new ProblemException("plan-limit", `The ${e.plan.name} plan includes ${cap} environments in a project`);
    const orgId = this.tenant.orgId()!;
    // Deleted rows are kept in deleted_rows by the trigger (migration 0032), as for every product table.
    await this.tx.deleteFrom("default_environments").execute();
    await this.tx
      .insertInto("default_environments")
      .values(list.map((i, position) => ({ org_id: orgId, name: i.name, production: i.production, position })))
      .execute();
    return list;
  }

  async createEnvironment(
    projectId: string,
    name: string,
    description: string,
    production: boolean | undefined = false,
  ): Promise<Environment> {
    validateName(name);
    validateDescription(description);
    await this.access.require(projectId, "admin");
    await this.requireProject(projectId);
    await this.plan.room("environments_per_project", { projectId });
    const row = await this.tx
      .insertInto("environments")
      .values({ org_id: this.tenant.orgId()!, project_id: projectId, name, description, production })
      .returning(ENV_COLS)
      .executeTakeFirstOrThrow();
    return toEnvironment(row);
  }

  async getEnvironment(projectId: string, id: string): Promise<Environment> {
    await this.access.require(projectId, "viewer");
    const row = await this.tx
      .selectFrom("environments")
      .select(ENV_COLS)
      .where("id", "=", id)
      .where("project_id", "=", projectId)
      .executeTakeFirst();
    if (!row) throw new ProblemException("not-found");
    return toEnvironment(row);
  }

  async listEnvironments(projectId: string, page: Page) {
    await this.access.require(projectId, "viewer");
    await this.requireProject(projectId);
    let q = this.tx.selectFrom("environments").select(ENV_COLS).where("project_id", "=", projectId);
    if (page.after) q = q.where("id", ">", page.after);
    const rows = await q
      .orderBy("id")
      .limit(page.limit + 1)
      .execute();
    return paged(rows.map(toEnvironment), page);
  }

  async patchEnvironment(projectId: string, id: string, patch: EnvironmentPatch): Promise<Environment> {
    if (patch.production == null) validatePatch(patch);
    else {
      if (patch.name != null) validateName(patch.name);
      if (patch.description != null) validateDescription(patch.description);
    }
    await this.access.require(projectId, "admin");
    const row = await this.tx
      .updateTable("environments")
      .set({
        ...(patch.name != null ? { name: patch.name } : {}),
        ...(patch.description != null ? { description: patch.description } : {}),
        ...(patch.production != null ? { production: patch.production } : {}),
        updated_at: sql<Date>`now()`,
      })
      .where("id", "=", id)
      .where("project_id", "=", projectId)
      .returning(ENV_COLS)
      .executeTakeFirst();
    if (!row) throw new ProblemException("not-found");
    return toEnvironment(row);
  }

  async deleteEnvironment(projectId: string, id: string): Promise<void> {
    await this.access.require(projectId, "admin");
    const res = await this.tx
      .deleteFrom("environments")
      .where("id", "=", id)
      .where("project_id", "=", projectId)
      .executeTakeFirst();
    if (res.numDeletedRows === 0n) throw new ProblemException("not-found");
  }
}
