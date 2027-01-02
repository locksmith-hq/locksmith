// Changes to projects, environments and what is allowed in them.
import { refName } from "./events";
import { api, id, ids, secs } from "./ids";
import { envName, toEnv } from "./views";
import type { Client, Limits } from "@locksmith/control-plane-client";
import * as seed from "../data";
import { opensByGrantOnly } from "../permissions";

export const projectChanges = {
  /** The API gives a new project a copy of the workspace's default environments; learn their ids. */
  async createProject(name: string, description = "") {
    const pid = (await api!.createProject(description ? { name, description } : { name })).id;
    ids.project.set(name, pid);
    const envs = await api!.listEnvironments(pid);
    for (const e of envs) ids.env.set(`${name}/${e.name}`, e.id);
    return envs.map(toEnv);
  },
  async createEnv(project: string, env: string) {
    ids.env.set(`${project}/${env}`, (await api!.createEnvironment(id("project", project), { name: env })).id);
  },
  /** Tags an environment production, or takes the tag off. */
  async setProduction(project: string, env: string, production: boolean) {
    await api!.updateEnvironment(id("project", project), id("env", `${project}/${env}`), { production });
  },
  /** Sets what agents may do without asking with an environment's secrets; `null` limits takes them off. */
  async setEnvironmentLimits(project: string, env: string, limits: Limits | null, agentIdentities: boolean) {
    const now = await api!.updateEnvironment(id("project", project), id("env", `${project}/${env}`), {
      agent_limits: { limits, agent_identities: agentIdentities },
    });
    return toEnv(now).limits;
  },
  /** Which differences between a project's environments are on purpose, by environment name. */
  async comparison(project: string): Promise<seed.Comparison> {
    const { environments } = await api!.getEnvironmentComparison(id("project", project));
    const named = environments.map((e) => ({
      ...e,
      env: envName(project, e.environment_id)!,
    }));
    return {
      leftOut: named.filter((e) => !e.compared).map((e) => e.env),
      notNeeded: Object.fromEntries(named.map((e) => [e.env, e.not_needed])),
    };
  },
  /** Leaves an environment out of the comparison, or says which secrets it does without on purpose. */
  async setComparison(project: string, env: string, change: Parameters<Client["updateEnvironmentComparison"]>[2]) {
    await api!.updateEnvironmentComparison(id("project", project), id("env", `${project}/${env}`), change);
  },
  /** The workspace's list for new projects (owners and admins). Existing projects keep their environments. */
  async setDefaultEnvs(envs: seed.DefaultEnv[]) {
    await api!.setDefaultEnvironments(envs);
  },
  /** Renames one project's environment; its secrets stay in it. */
  async renameEnv(project: string, env: string, name: string) {
    const eid = id("env", `${project}/${env}`);
    await api!.updateEnvironment(id("project", project), eid, { name });
    ids.env.delete(`${project}/${env}`);
    ids.env.set(`${project}/${name}`, eid);
  },
  async deleteEnv(project: string, env: string) {
    await api!.deleteEnvironment(id("project", project), id("env", `${project}/${env}`));
    ids.env.delete(`${project}/${env}`);
  },
  /** A project's picture as an image data URL, or null to remove it (project admins). */
  async setProjectAvatar(project: string, avatar: string | null) {
    await api!.setProjectAvatar(id("project", project), avatar);
  },
  /** Renames a project; the console then knows its ids, and its environments', by the new name. */
  async renameProject(project: string, name: string, description?: string) {
    const pid = id("project", project);
    await api!.updateProject(pid, description === undefined ? { name } : { name, description });
    ids.project.delete(project);
    ids.project.set(name, pid);
    const moved = [...ids.env].filter(([k]) => k.startsWith(`${project}/`));
    for (const [k, v] of moved) {
      ids.env.delete(k);
      ids.env.set(`${name}/${k.slice(project.length + 1)}`, v);
    }
  },
  /** Saves a project's description; also a new name (the ids then follow it, see `renameProject`). */
  async saveProject(project: string, change: { name?: string; description?: string }) {
    if (change.name === undefined) return void (await api!.updateProject(id("project", project), change));
    await projectChanges.renameProject(project, change.name, change.description);
  },
  /** The control plane deletes the project's environments, secrets and grants with it. */
  async deleteProject(project: string) {
    await api!.deleteProject(id("project", project));
    ids.project.delete(project);
    for (const k of ids.env.keys()) if (k.startsWith(`${project}/`)) ids.env.delete(k);
  },
  /** Turns a built-in policy on or off for the workspace (owners); answers the state the API keeps. */
  async setPolicy(key: seed.PolicyState["policy"], enabled: boolean) {
    const p = await api!.setPolicy(key, enabled);
    const at = seed.policies.items.find((x) => x.policy === p.policy);
    if (at) at.enabled = p.enabled;
    return p.enabled;
  },
  /** Who holds production access on a project beyond its managers, and whether the viewer may change it. */
  async productionAccess(project: string): Promise<{ canManage: boolean; items: seed.ProductionGrant[] }> {
    if (opensByGrantOnly(project)) return { canManage: false, items: [] };
    const list = await api!.listProductionAccess(id("project", project));
    return {
      canManage: list.can_manage,
      items: list.items.map((a) => ({
        id: a.id,
        who: a.user_id ? refName(`user:${a.user_id}`) : (a.group_id ?? ""),
        group: !a.user_id,
        expires: a.expires_at ? secs(a.expires_at) : null,
        reason: a.reason,
      })),
    };
  },
  /** Gives a member production access on a project, then reads the list again. */
  async giveProductionAccess(project: string, email: string) {
    await api!.giveProductionAccess(id("project", project), {
      user_id: id("member", email),
    });
    return projectChanges.productionAccess(project);
  },
  async removeProductionAccess(project: string, accessId: string) {
    await api!.removeProductionAccess(id("project", project), accessId);
    return projectChanges.productionAccess(project);
  },
};
