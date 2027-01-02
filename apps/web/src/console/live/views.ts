// What the API answers, as the console shows it.
import type {
  AccessGrant,
  AgentScopeGrant,
  AgentSession,
  AnnouncementList,
  Notification,
  ServiceAccountGrant,
} from "@locksmith/control-plane-client";
import * as seed from "../data";
import { refName } from "./events";
import { ids, secs, type AccountAccess } from "./ids";
import type { AgentProfileOf, ApiOf } from "./types";

/**
 * A session as the Sessions page shows it: one connection, which may use several secrets and kinds. Each used slug is
 * a secret (its project, environment and name come from the secrets already loaded) or `agent` for the agent MCP
 * endpoint. The project and environment are set when every secret it used is in the same one. The API says whether it
 * is live, ended or revoked.
 */
export function toSession(s: AgentSession): seed.Session {
  const used = s.used ?? [];
  const kinds = [...new Set(used.map((u) => u.kind))];
  const secrets = used.filter((u) => u.kind !== "mcp").map((u) => seed.secrets.find((x) => x.id === u.slug));
  const places = [...new Set(secrets.map((x) => (x ? `${x.project}\u0000${x.env}` : "")))];
  const [project, env] = places.length === 1 && places[0] ? places[0].split("\u0000") : ["", ""];
  const names = [
    ...new Set([
      ...secrets.map((x) => x?.name ?? "A secret you cannot see"),
      ...(kinds.includes("mcp") ? ["Agent MCP"] : []),
    ]),
  ];
  return {
    id: s.id,
    agent: s.agent_name,
    project: project ?? "",
    env: env ?? "",
    secrets: names,
    started: secs(s.started_at),
    state: s.state !== "live" ? s.state : s.blocked ? "blocked" : "active",
    ...(s.ended_at ? { endedAt: secs(s.ended_at) } : {}),
    ...(kinds[0] ? { kind: kinds[0] } : {}),
    kinds,
    conversation: s.conversation ?? null,
    calls: s.calls ?? 0,
    ip: s.ip ?? null,
    userAgent: s.user_agent ?? null,
    lastSeen: secs(s.last_seen_at),
  };
}

/** A project's or an environment's name from its id, as the console names them. */
export const nameOf = (map: Map<string, string>, value: string) => [...map].find(([, v]) => v === value)?.[0];

/** An environment's name within its project, from its id; null for none (a whole project). */
export const envName = (project: string, envId: string | null | undefined) =>
  envId ? (nameOf(ids.env, envId) ?? `${project}/${envId}`).split("/").slice(1).join("/") : null;

export function toAccountAccess(g: ServiceAccountGrant): AccountAccess {
  const project = nameOf(ids.project, g.project_id) ?? g.project_id;
  return {
    id: g.id,
    project,
    env: envName(project, g.environment_id) ?? g.environment_id,
    secretId: g.secret_id ?? null,
    includesRestricted: g.includes_restricted,
    active: g.active,
    expiresAt: g.expires_at,
  };
}

/** An agent's grant on a whole environment or project as the Grants page keeps it. */
export function toAgentScope(a: AgentScopeGrant): seed.AgentScopeGrant {
  const project = nameOf(ids.project, a.project_id) ?? a.project_id;
  return {
    id: a.id,
    agent: nameOf(ids.agent, a.agent_id) ?? a.agent_id,
    project,
    env: envName(project, a.environment_id),
    expires: a.expires_at ? secs(a.expires_at) : null,
    given: secs(a.created_at),
    includesRestricted: a.includes_restricted,
  };
}

/** A grant to a person or a group as the Grants page keeps it. */
export function toPersonGrant(a: AccessGrant): seed.PersonGrant {
  const project = nameOf(ids.project, a.project_id) ?? a.project_id;
  const env = envName(project, a.environment_id);
  return {
    id: a.id,
    who: a.user_id ? refName(`user:${a.user_id}`) : (a.group_id ?? ""),
    group: !a.user_id,
    project,
    env,
    secret: a.secret_id ?? null,
    canWrite: a.can_write,
    expires: a.expires_at ? secs(a.expires_at) : null,
    given: secs(a.created_at),
    canManage: a.can_manage,
  };
}

/** A notification as the console's stores keep it. The words come from the API, the same as the email's. */
export function toNotice(n: Notification) {
  return {
    id: n.id,
    at: secs(n.created_at),
    read: n.read_at !== null,
    title: n.title,
    body: n.body,
    product: n.product,
    level: n.level,
    href: `#${n.payload.link}`,
  };
}

/** The megaphone's rows from the API. */
export function toAnnouncements(list: AnnouncementList) {
  return list.items.map((a) => ({
    id: a.id,
    at: secs(a.publish_at),
    title: a.title,
    body: a.body,
    link: a.link_url ? { url: a.link_url, label: a.link_label ?? undefined } : undefined,
  }));
}

/** An agent as the pages read it. */
export function toAgent(a: ApiOf<"listAgents">[number], p: AgentProfileOf | undefined) {
  const seen = p?.usage.last_seen_at;
  return {
    name: a.name,
    description: a.description,
    icon: "s_claude" as const,
    machine: p?.product ? [p.product, p.mcp?.version].filter(Boolean).join(" ") : "",
    enrolled: secs(a.created_at),
    // Null until its first call through the gateway. An API that sends no profile leaves the last change.
    lastSeen: seen ? secs(seen) : p ? null : secs(a.updated_at),
    limits: a.limits,
    ...(p ? { profile: p } : {}),
  };
}

/** A secret as the pages read it, with the grants on it. */
export const toSecret = (
  p: { name: string },
  e: { name: string; restricted?: boolean },
  s: ApiOf<"listSecrets">[number],
  grants: ApiOf<"listGrants">,
  agentName: ReadonlyMap<string, string>,
): seed.Secret => ({
  id: s.id,
  project: p.name,
  env: e.name,
  name: s.name,
  version: s.version_count,
  updated: secs(s.updated_at),
  lastUsed: s.last_used_at ? secs(s.last_used_at) : null,
  restricted: s.restricted || e.restricted,
  // Only owners and admins are told a secret is a decoy; to everyone else it reads like any other.
  decoy: s.decoy === true || undefined,
  cloudRole: s.cloud_role || undefined,
  dynamic: s.dynamic || undefined,
  grants: grants.map((g) => ({
    agent: agentName.get(g.agent_id) ?? g.agent_id,
    expires: g.expires_at ? secs(g.expires_at) : null,
    mode: g.mode,
    given: secs(g.created_at),
  })),
});

export const toEnv = (e: ApiOf<"listEnvironments">[number]) => ({
  name: e.name,
  production: e.production,
  limits: e.agent_limits?.limits
    ? {
        limits: e.agent_limits.limits,
        agentIdentities: e.agent_limits.agent_identities,
      }
    : undefined,
});

/** A project as the pages read it, with its environments. */
export const toProject = (p: ApiOf<"listProjects">[number], envs: ApiOf<"listEnvironments">) =>
  Object.assign(seed.newProject(p.name, envs.map(toEnv)), {
    description: p.description,
    avatar: p.avatar ?? undefined,
  });
