// Projects, their environments, and what is allowed in them.
import type {
  Comparison,
  ComparisonPatch,
  DefaultEnvironment,
  Environment,
  EnvironmentComparison,
  EnvironmentPatch,
  NewEnvironment,
  NewProductionAccess,
  NewProject,
  Patch,
  Policy,
  PolicyKey,
  ProductionAccess,
  ProductionAccessList,
  Project,
  ProjectRoles,
} from "../types";
import type { Http } from "../http";

export interface ProjectCalls {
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
  /** Replaces that list (owners and admins). */
  setDefaultEnvironments(items: { name: string; production?: boolean }[]): Promise<DefaultEnvironment[]>;
  /** Set a project's picture (project admins), or remove it with null. */
  setProjectAvatar(projectId: string, avatar: string | null): Promise<Project>;
}

export const projectCalls = ({ all, c, q, run }: Http): ProjectCalls => ({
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
  setDefaultEnvironments: async (items) =>
    (await run(c.PUT("/v1/orgs/current/default-environments", { body: { items } }))).items,
  setProjectAvatar: (project_id, avatar) =>
    run(
      c.PUT("/v1/projects/{project_id}/avatar", {
        params: { path: { project_id } },
        body: { avatar },
      }),
    ),
});
