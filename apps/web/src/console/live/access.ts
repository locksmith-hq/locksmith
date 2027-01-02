// Who may use a secret.
import * as seed from "../data";
import { api, grantKind, id, ids, iso, secs } from "./ids";
import { nameOf, toAgentScope, toPersonGrant } from "./views";

export const accessChanges = {
  /** Gives a member one key (`secretId`) or every secret of the environment (`null`), PK-1. */
  async giveAccess(
    email: string,
    project: string,
    env: string,
    secretId: string | null,
    canWrite: boolean,
    expires: number | null,
  ): Promise<seed.PersonGrant> {
    const g = await api!.giveAccessGrant({
      user_id: id("member", email),
      project_id: id("project", project),
      environment_id: id("env", `${project}/${env}`),
      secret_id: secretId,
      can_write: canWrite,
      expires_at: iso(expires),
    });
    return toPersonGrant(g);
  },
  /** Renews a person's grant from now, or changes whether it writes. */
  async changeAccess(grantId: string, change: { expires?: number | null; canWrite?: boolean }) {
    return toPersonGrant(
      await api!.changeAccessGrant(grantId, {
        ...("expires" in change ? { expires_at: iso(change.expires ?? null) } : {}),
        ...(change.canWrite !== undefined ? { can_write: change.canWrite } : {}),
      }),
    );
  },
  async removeAccess(grantId: string) {
    await api!.removeAccessGrant(grantId);
  },
  /**
   * Gives every user and agent every target, in one call: a key (`secret`), a whole environment (`env` only) or a
   * whole project (neither). All or nothing. Returns what the API made, as the Grants page keeps it.
   */
  async giveMany(input: {
    users: string[];
    agents: string[];
    targets: { project: string; env: string | null; secret: string | null }[];
    canWrite: boolean;
    expires: number | null;
    reason: string;
  }) {
    const given = await api!.giveGrants({
      users: input.users.map((email) => id("member", email)),
      agents: input.agents.map((name) => id("agent", name)),
      targets: input.targets.map((t) => ({
        project_id: id("project", t.project),
        ...(t.env ? { environment_id: id("env", `${t.project}/${t.env}`) } : {}),
        ...(t.secret ? { secret_id: t.secret } : {}),
      })),
      can_write: input.canWrite,
      expires_at: iso(input.expires),
      reason: input.reason,
    });
    const agentKeys = given.agent_grants.map((g) => {
      const agent = nameOf(ids.agent, g.agent_id) ?? g.agent_id;
      ids.grant.set(`${g.secret_id}|${agent}`, g.id);
      grantKind.set(`${g.secret_id}|${agent}`, {
        mode: g.mode ?? "relay",
        scope: g.scope ?? null,
      });
      return {
        secret: g.secret_id,
        agent,
        expires: g.expires_at ? secs(g.expires_at) : null,
      };
    });
    return {
      people: given.access_grants.map(toPersonGrant),
      agentKeys,
      scopes: given.scope_grants.map(toAgentScope),
      unchanged: given.unchanged,
    };
  },
  async revokeScope(grantId: string) {
    await api!.revokeAgentScopeGrant(grantId);
  },
  /** Restricts a secret to those who manage its project and those granted it, or opens it again (PK-3). */
  async restrict(secretId: string, project: string, env: string, restricted: boolean) {
    await api!.setSecretRestricted(id("project", project), id("env", `${project}/${env}`), secretId, restricted);
  },
};
