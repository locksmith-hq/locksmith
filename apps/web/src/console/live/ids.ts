// The API's ids of what the console shows by name.
import type {
  AgentGrant,
  Client,
  GatewayBinding,
  KubernetesCluster,
  WorkloadIdentity,
} from "@locksmith/control-plane-client";
import { live } from "../paid";
import * as seed from "../data";
import { envName, nameOf } from "./views";
import type { Binding } from "../pages/bindings-data";

export const secs = (iso: string) => Math.floor(Date.parse(iso) / 1000);

/** How many reads the first load runs at once when it fans out per project, environment or agent. */
export const FAN_OUT = 6;
/** `items.map(fn)` with at most `limit` calls running at once; results keep the items' order. The first failure
 * rejects the whole, as `Promise.all` does, and no new call starts after it. */
export async function mapLimit<T, R>(items: readonly T[], limit: number, fn: (item: T, i: number) => Promise<R>) {
  const out = Array.from<R>({ length: items.length });
  let next = 0;
  let failed = false;
  const worker = async () => {
    while (!failed && next < items.length) {
      const i = next++;
      try {
        out[i] = await fn(items[i]!, i);
      } catch (e) {
        failed = true;
        throw e;
      }
    }
  };
  await Promise.all(Array.from({ length: Math.min(Math.max(1, limit), items.length) }, worker));
  return out;
}
export const put = <T>(into: T[], rows: T[]) => void into.splice(0, into.length, ...rows);

export let api: Client | undefined;
export const setApi = (c: Client) => {
  api = c;
  // What a paid page may use of the connection (paid.ts): the same token and workspace, and the API's ids.
  live.send = c.send;
  live.id = (kind, key) => ids[kind].get(key);
};
// The console names things (a project, an agent); the API wants their ids.
/** A role on one project that an invite gives, as the console names it. */
export interface InviteProjectPick {
  project: string;
  role: seed.ProjectRole;
}

export const ids = {
  project: new Map<string, string>(),
  env: new Map<string, string>(),
  agent: new Map<string, string>(),
  grant: new Map<string, string>(),
  // By email: the page knows people and invites by their address.
  member: new Map<string, string>(),
  invite: new Map<string, string>(),
  machine: new Map<string, string>(),
  // By name: the groups the members list names (paid builds), so a rule for a group can show its name.
  group: new Map<string, string>(),
};
/** The API id (`prj_…`) of the project the console shows by `name`, when it knows it. */
export const projectIdOf = (name: string): string | undefined => ids.project.get(name);
/** The API id of a project's environment, by their names, when the console knows it. */
export const environmentIdOf = (project: string, env: string): string | undefined => ids.env.get(`${project}/${env}`);
/** The console's name of a project from its API id (`prj_…`), so an address may name a project by either. */
export const projectNameOf = (id: string): string | undefined => {
  for (const [name, v] of ids.project) if (v === id) return name;
  return undefined;
};
/** Secrets a service account may read: one, or every secret of an environment (`secretId` null). */
export interface AccountAccess {
  id: string;
  project: string;
  env: string;
  secretId: string | null;
  includesRestricted: boolean;
  active: boolean;
  expiresAt: string;
}
export type GiveAccountAccess = Pick<AccountAccess, "project" | "env" | "secretId" | "includesRestricted"> & {
  /** Null for the longest the API allows. */
  expiresAt: string | null;
};
/** A Kubernetes cluster that pulls an environment, with the environment's name. */
export type LiveCluster = KubernetesCluster & { env: string };

// Each grant's mode and scope, by "<secret id>|<agent>", so changing its expiry (revoke, then grant) keeps them.
export type GrantKind = { mode: AgentGrant["mode"]; scope: AgentGrant["scope"] };
export const grantKind = new Map<string, GrantKind>();
// Workload identities (the Machine identities page), as the control plane lists them; empty on sample data.
export let identities: WorkloadIdentity[] = [];
export const setIdentities = (list: WorkloadIdentity[]) => {
  identities = list;
};
/** The organization's workload identities. The Machine identities page reads them once per project it opens. */
export const workloadIdentities = (): readonly WorkloadIdentity[] => identities;
/** The trusted agent platforms: workload identities of kind `wag`, which name no agent. */
export const agentPlatforms = (): readonly WorkloadIdentity[] => identities.filter((w) => w.issuer_kind === "wag");
/** "project" or "project/environment" for a platform's starting access, as the console names them. */
export const platformAccessNames = (w: WorkloadIdentity): string[] =>
  (w.access ?? []).map((a) => {
    const project = nameOf(ids.project, a.project_id) ?? a.project_id;
    const env = envName(project, a.environment_id);
    return env ? `${project}/${env}` : project;
  });
/** The agents the console knows on the control plane, including those created since the page loaded. */
export const agentNames = () => [...ids.agent.keys()];
/** Gateway bindings as the Bindings page keeps them. */
export const bindingRows = (bs: GatewayBinding[]): Binding[] =>
  bs.map((b) => ({
    id: b.id,
    kind: b.kind,
    name: b.name,
    spec: b.spec,
    source: b.source,
  }));
/** An agent's own id (`agt_...`), which its code signs in with; undefined on sample data. */
export const agentIdOf = (name: string): string | undefined => ids.agent.get(name);
/** The console's name for an agent id, or the id itself for an agent it does not know. */
export const agentNameOf = (agentId: string) => [...ids.agent].find(([, v]) => v === agentId)?.[0] ?? agentId;
export const orgRole = (role: string) => {
  const r = role.toLowerCase();
  if (r !== "owner" && r !== "admin" && r !== "member") throw new Error(`The control plane has no role named ${role}.`);
  return r;
};
export const id = (kind: keyof typeof ids, key: string) => {
  const v = ids[kind].get(key);
  if (!v) throw new Error(`The console has no id for ${key}. Reload the page.`);
  return v;
};
// Where the next page of older audit events starts; null when everything is loaded, or on sample data.
export let older: string | null = null;
export const setOlder = (cursor: string | null) => {
  older = cursor;
};
/** True while the control plane has audit events older than those shown. */
export const hasOlderEvents = () => older !== null;

/**
 * The API's id for an agent (by name), a member (by email) or a project (by name), and back. Undefined for one the
 * console does not know, and always on sample data.
 */
export const apiIdOf = (kind: "agent" | "member" | "project" | "group", key: string): string | undefined =>
  ids[kind].get(key);
export const apiNameOf = (kind: "agent" | "member" | "project" | "group", value: string): string | undefined =>
  [...ids[kind]].find(([, v]) => v === value)?.[0];

/** The names of the groups the console knows: those its members are in. */
export const groupNames = (): string[] => [...ids.group.keys()].sort((a, b) => a.localeCompare(b));

/** A user's public id (`usr_...`) by their email, when the console knows them as a member. */
export const userIdOf = (email: string): string | undefined => ids.member.get(email);
/** The email of the member with public id `userId`, when the console knows them. */
export const emailOfUser = (userId: string): string | undefined => [...ids.member].find(([, v]) => v === userId)?.[0];

export const iso = (ts: number | null) => (ts === null ? null : new Date(ts * 1000).toISOString());
