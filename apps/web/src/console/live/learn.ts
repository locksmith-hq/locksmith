// What others changed shows without a reload.
import type { AgentProfileOf, ApiOf } from "./types";
import { FAN_OUT, api, grantKind, ids, mapLimit, secs } from "./ids";
import * as seed from "../data";
import { cap } from "./orgs";
import { setGrantOnlyProjects, setManagedProjects } from "../permissions";
import type { AuditEvent } from "@locksmith/control-plane-client";
import { toAgent, toProject, toSecret } from "./views";

/** Learns a grant's id and kind, so the pages can change it. */
export function learnGrant(g: ApiOf<"listGrants">[number], agent: string | undefined) {
  ids.grant.set(`${g.secret_id}|${agent}`, g.id);
  grantKind.set(`${g.secret_id}|${agent}`, {
    mode: g.mode,
    scope: g.scope ?? null,
  });
}

/** The viewer's role in a project, as the API enforces it; undefined when they cannot open it. */
export function ownRole(
  p: { id: string; name: string },
  reach: ApiOf<"projectRoles">,
  email: string,
): seed.ProjectRole | undefined {
  const rank = { viewer: 1, developer: 2, admin: 3 } as const;
  const one = reach.projects.find((x) => x.project_id === p.id)?.role;
  const best = [reach.everywhere, one].reduce<keyof typeof rank | null | undefined>(
    (a, b) => (!a ? b : !b ? a : rank[a] >= rank[b] ? a : b),
    undefined,
  );
  // Without a role, a grant to the viewer (or to a group of theirs) in the project still opens it (PK-2): they
  // see the granted secrets only, so they open it as a viewer.
  const granted = seed.personGrants.some((g) => g.project === p.name && (g.who === email || (g.group && !g.canManage)));
  const role = best ?? (granted ? "viewer" : undefined);
  return role && (cap(role) as seed.ProjectRole);
}

/** Tells the pages which projects the viewer manages by a role on the project itself, and where they have none. */
export function learnManaged(projects: { id: string; name: string }[], reach: ApiOf<"projectRoles">) {
  const admin = new Set(reach.projects.filter((x) => x.role === "admin").map((x) => x.project_id));
  setManagedProjects(projects.filter((p) => admin.has(p.id)).map((p) => p.name));
  const withRole = new Set(reach.projects.map((x) => x.project_id));
  setGrantOnlyProjects(reach.everywhere ? [] : projects.filter((p) => !withRole.has(p.id)).map((p) => p.name));
}

/** What {@link learnNew} looks for: things an app, another user or another tab made while this console was open. */
const NEW_KINDS = ["project.created", "environment.created", "secret.created", "agent.created", "grant.created"];
/** The newest event read, so {@link learnNew} looks only at what came after it. */
export let newestSeq = 0;
export const setNewestSeq = (seq: number) => {
  newestSeq = seq;
};
let learning: Promise<Learned | null> | undefined;
export interface Learned {
  agents: seed.Agent[];
  projectMembers: typeof seed.projectMembers;
}

/**
 * Adds what was made elsewhere since the console opened (by a connected app, another user, another tab): its projects,
 * environments, secrets, agents and grants. One small read of the audit log when nothing is new; then only the lists
 * that hold something this console does not know. Answers what the shell keeps in its own state, or null for nothing new.
 */
export function learnNew(): Promise<Learned | null> {
  learning ??= readNew()
    .then((found) => {
      if (found) shell?.(found);
      return found;
    })
    .finally(() => (learning = undefined));
  return learning;
}

/**
 * What the viewer may open, in one line to compare: their permissions and, unless they open every project, their project
 * roles and the projects they see.
 */
export const accessLine = (
  permissions: Iterable<string>,
  reach: ApiOf<"projectRoles">,
  projects: ApiOf<"listProjects">,
): string => {
  const held = [...permissions].sort();
  if (held.includes("projects.all")) return JSON.stringify(held);
  const roles = reach.projects.map((p) => `${p.project_id} ${p.role}`).sort();
  return JSON.stringify([held, reach.everywhere, roles, reach.everywhere ? [] : projects.map((p) => p.id).sort()]);
};
/** The access the console on screen was drawn for; null when the API did not say. */
export let ownAccess: string | null = null;
export const setOwnAccess = (access: string | null) => {
  ownAccess = access;
};

/** Whether the viewer's own access changed since the console opened, or they are no longer in the workspace. */
export async function ownAccessChanged(): Promise<boolean> {
  if (!api || ownAccess === null) return false;
  const client = api;
  const was = ownAccess;
  try {
    const mine = await client.myPermissions();
    const all = mine.permissions.includes("projects.all");
    const [reach, projects] = all
      ? [{ everywhere: null, projects: [] }, []]
      : await Promise.all([client.projectRoles(), client.listProjects()]);
    return accessLine(mine.permissions, reach, projects) !== was;
  } catch (e) {
    const status = (e as { status?: number } | null)?.status;
    if (status === 403 || status === 404) return true;
    throw e;
  }
}

let shell: ((found: Learned) => void) | undefined;
/** The shell takes what any page's {@link learnNew} finds: it is read once, so a result nobody took would be lost. */
export function onLearned(take: (found: Learned) => void): () => void {
  shell = take;
  return () => {
    if (shell === take) shell = undefined;
  };
}

async function readNew(): Promise<Learned | null> {
  if (!api) return null;
  const client = api;
  const page = await client.listAuditEvents({
    limit: 100,
    filter: { kind: NEW_KINDS },
  });
  const events = page.items.filter((e) => e.seq > newestSeq);
  if (!events.length) return null;
  const { useSecrets } = await import("../pages/gateway-data");
  const attr = (e: AuditEvent, k: string) => {
    const v = (e.attrs as Record<string, { id?: unknown } | undefined> | null)?.[k]?.id;
    return typeof v === "string" ? v : undefined;
  };
  const known = {
    project: new Set(ids.project.values()),
    env: new Set(ids.env.values()),
    agent: new Set(ids.agent.values()),
    grant: new Set(ids.grant.values()),
    secret: new Set(useSecrets.get().map((s) => s.id)),
  };
  const projectsToRead = new Set<string>();
  const envsToRead = new Set<string>();
  const agentsToRead = new Set<string>();
  let newAgent = false;
  for (const e of events) {
    const target = e.target?.split(":")[1] ?? "";
    const project = attr(e, "project_id");
    const env = attr(e, "environment_id");
    const agent = attr(e, "agent_id");
    if (e.kind === "project.created" && project && !known.project.has(project)) projectsToRead.add(project);
    if (e.kind === "environment.created" && project && env && !known.env.has(env)) projectsToRead.add(project);
    if (e.kind === "secret.created" && project && env && !known.secret.has(target)) {
      if (!known.env.has(env)) projectsToRead.add(project);
      envsToRead.add(env);
    }
    if (e.kind === "agent.created" && !known.agent.has(target)) newAgent = true;
    if (e.kind === "grant.created" && agent && !known.grant.has(target)) {
      if (!known.agent.has(agent)) newAgent = true;
      agentsToRead.add(agent);
    }
  }

  // Read everything first and show it after: a read that fails half-way leaves nothing marked as known, so the next look
  // finds all of it again.
  let projects: ApiOf<"listProjects"> = [];
  let reach: ApiOf<"projectRoles"> | undefined;
  if (projectsToRead.size || envsToRead.size)
    [projects, reach] = await Promise.all([client.listProjects(), client.projectRoles()]);
  // One this viewer may not open is not in the list, and stays unknown. A project whose environment holds something new
  // is read too, for the environment's name and whether it is restricted.
  const touched = new Set(events.flatMap((e) => attr(e, "project_id") ?? []));
  const found = projects.filter((p) => projectsToRead.has(p.id) || touched.has(p.id));
  const envs = await mapLimit(found, FAN_OUT, (p) => client.listEnvironments(p.id));
  for (const e of envs.flat()) if (!known.env.has(e.id)) envsToRead.add(e.id);

  let fresh: ApiOf<"listAgents"> = [];
  let profiles: AgentProfileOf[] = [];
  if (newAgent) {
    const [list, read] = await Promise.all([
      client.listAgents(),
      client.listAgentProfiles().catch(() => ({ items: [] as AgentProfileOf[] })),
    ]);
    fresh = list.filter((a) => !known.agent.has(a.id));
    profiles = read.items;
  }
  const agentName = new Map([...ids.agent].map(([name, id]) => [id, name]));
  for (const a of fresh) agentName.set(a.id, a.name);
  const grants = (
    await mapLimit(
      [...agentsToRead].filter((a) => agentName.has(a)),
      FAN_OUT,
      (a) => client.listGrants(a),
    )
  ).flat();

  const places = found.flatMap((project, i) =>
    envs[i]!.filter((e) => envsToRead.has(e.id)).map((env) => ({
      project,
      env,
    })),
  );
  const lists = await mapLimit(places, FAN_OUT, async (at) => ({
    at,
    secrets: await client.listSecrets(at.project.id, at.env.id),
  }));

  let members = seed.projectMembers;
  if (reach) learnManaged(projects, reach);
  found.forEach((p, i) => {
    ids.project.set(p.name, p.id);
    for (const e of envs[i]!) ids.env.set(`${p.name}/${e.name}`, e.id);
    const row = toProject(p, envs[i]!);
    const at = seed.projects.findIndex((x) => x.id === p.name);
    if (at < 0) seed.projects.push(row);
    else seed.projects[at] = row;
    const email = seed.account.email;
    const role = email && reach ? ownRole(p, reach, email) : undefined;
    if (email && role) members = { ...members, [p.name]: { ...members[p.name], [email]: role } };
  });
  for (const a of fresh) ids.agent.set(a.name, a.id);
  const agents: seed.Agent[] = fresh.map((a) =>
    toAgent(
      a,
      profiles.find((p) => p.agent_id === a.id),
    ),
  );
  for (const g of grants) learnGrant(g, agentName.get(g.agent_id));
  const read = lists.flatMap(({ at, secrets }) => secrets.map((s) => toSecret(at.project, at.env, s, [], agentName)));
  // The ledger and the sessions name secrets from this list (refName).
  const named = new Set(seed.secrets.map((s) => s.id));
  seed.secrets.push(...read.filter((s) => !named.has(s.id)));
  useSecrets.set((now) => {
    const have = new Set(now.map((s) => s.id));
    const added = read.filter((s) => !have.has(s.id));
    return [...now, ...added].map((s) => {
      const given = grants.filter((g) => g.secret_id === s.id);
      if (!given.length) return s;
      const who = new Set(given.map((g) => agentName.get(g.agent_id)));
      return {
        ...s,
        grants: [
          ...s.grants.filter((g) => !who.has(g.agent)),
          ...given.map((g) => ({
            agent: agentName.get(g.agent_id) ?? g.agent_id,
            expires: g.expires_at ? secs(g.expires_at) : null,
            mode: g.mode,
            given: secs(g.created_at),
          })),
        ],
      };
    });
  });
  // Only once everything was read: after a failure the next look finds the same events again.
  newestSeq = Math.max(newestSeq, ...events.map((e) => e.seq));
  return { agents, projectMembers: members };
}
