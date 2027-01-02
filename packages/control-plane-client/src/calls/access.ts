// Who may use a secret: grants to users and agents.
import type { AccessGrant, AccessGrantPatch, AgentScopeGrant, GivenGrants, NewAccessGrant, NewGrants } from "../types";
import type { Http } from "../http";

export interface AccessCalls {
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
  /** Restrict a secret, or open it to its project again (workspace owners and admins, project admins). */
  setSecretRestricted(projectId: string, envId: string, secretId: string, restricted: boolean): Promise<void>;
  /** Restrict every secret of an environment, or open them again. */
  setEnvironmentRestricted(projectId: string, envId: string, restricted: boolean): Promise<void>;
}

export const accessCalls = ({ all, c, q, run }: Http): AccessCalls => ({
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
});
