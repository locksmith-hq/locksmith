// Real data for the console. `load` reads the control plane once, before the first render, and replaces the sample
// rows in ./data with what it returns; the pages keep reading ./data. Sample rows for things the API cannot serve
// yet (sessions, members, groups, sharing, integrations) are removed, so nothing invented sits next to real data.
// shortcut: read once per page load. Changes go through `write`; an action that is not wired to it yet still
// changes only the page's own copy.
import type { AuditEvent, Client, OrgMembership } from "@locksmith/control-plane-client";
import * as seed from "./data";
import { NOW } from "./time";

const secs = (iso: string) => Math.floor(Date.parse(iso) / 1000);
const put = <T>(into: T[], rows: T[]) => void into.splice(0, into.length, ...rows);

let api: Client | undefined;
const setApi = (c: Client) => void (api = c);
// The console names things (a project, an agent); the API wants their ids.
const ids = {
  project: new Map<string, string>(),
  env: new Map<string, string>(),
  agent: new Map<string, string>(),
  grant: new Map<string, string>(),
};
const id = (kind: keyof typeof ids, key: string) => {
  const v = ids[kind].get(key);
  if (!v) throw new Error(`The console has no id for ${key}. Reload the page.`);
  return v;
};
const toEvent = (e: AuditEvent): seed.Event => ({
  seq: e.seq,
  at: secs(e.at),
  label: e.kind,
  target: e.target ?? "",
  actor: e.actor,
  // Anything that is not a plain success reads as a denial, never as a success.
  outcome: e.outcome === "ok" ? "ok" : e.outcome === "redaction_failed" ? "redaction_failed" : "denied",
  digest: e.digest.slice(0, 8),
});
// Where the next page of older audit events starts; null when everything is loaded, or on sample data.
let older: string | null = null;
/** True while the control plane has audit events older than those shown. */
export const hasOlderEvents = () => older !== null;

const iso = (ts: number | null) => (ts === null ? null : new Date(ts * 1000).toISOString());

/** The changes the console can make through the API, by the names the pages use. */
export const remote = {
  async createProject(name: string) {
    ids.project.set(name, (await api!.createProject({ name })).id);
  },
  async createEnv(project: string, env: string) {
    ids.env.set(`${project}/${env}`, (await api!.createEnvironment(id("project", project), { name: env })).id);
  },
  async deleteEnv(project: string, env: string) {
    await api!.deleteEnvironment(id("project", project), id("env", `${project}/${env}`));
    ids.env.delete(`${project}/${env}`);
  },
  async grant(secretId: string, agent: string, expires: number | null) {
    const g = await api!.createGrant(id("agent", agent), {
      secret_id: secretId,
      mode: "relay",
      expires_at: iso(expires),
    });
    ids.grant.set(`${secretId}|${agent}`, g.id);
  },
  async revoke(secretId: string, agent: string) {
    await api!.revokeGrant(id("agent", agent), id("grant", `${secretId}|${agent}`));
    ids.grant.delete(`${secretId}|${agent}`);
  },
  /** A new expiry. The API cannot change a grant, so it is revoked first: a failure in between leaves less access, never more. */
  async regrant(secretId: string, agent: string, expires: number | null) {
    await remote.revoke(secretId, agent);
    await remote.grant(secretId, agent, expires);
  },
  /** Returns the enrollment secret. It is shown once by the caller and kept nowhere else. */
  async createAgent(name: string, description: string) {
    const e = await api!.createAgent({ name, description });
    ids.agent.set(name, e.agent.id);
    return e.enrollment_secret;
  },
  async rotateEnrollment(name: string) {
    return (await api!.rotateEnrollment(id("agent", name))).enrollment_secret;
  },
  async deleteAgent(name: string) {
    await api!.deleteAgent(id("agent", name));
    ids.agent.delete(name);
  },
  async setTool(toolId: string, on: boolean) {
    const [layer, ...name] = toolId.split(".");
    if (layer !== "hub" && layer !== "agent") throw new Error("Local MCP tools are switched in the desktop app.");
    await api!.setMcpTool(layer, name.join("."), on);
  },
  async revokeClient(clientId: string) {
    await api!.revokeMcpClient(clientId);
  },
  async saveDescription(project: string, description: string) {
    await api!.updateProject(id("project", project), { description });
  },
  /** The control plane deletes the project's environments, secrets and grants with it. */
  async deleteProject(project: string) {
    await api!.deleteProject(id("project", project));
    ids.project.delete(project);
    for (const k of ids.env.keys()) if (k.startsWith(`${project}/`)) ids.env.delete(k);
  },
  /** Appends the next page of older audit events to the list. */
  async olderEvents() {
    const page = await api!.listAuditEvents({ cursor: older, limit: 100 });
    seed.events.push(...page.items.map(toEvent));
    older = page.next ?? null;
  },
  /** For an action no endpoint serves: it refuses, so the console never says it saved what it did not. */
  async unsupported(what: string): Promise<never> {
    throw new Error(`${what} is not connected to the control plane yet.`);
  },
};

/**
 * Make a change: with a control plane, `call` it and run `local` (the page's own update) only once it succeeded,
 * else tell the user through `fail` and change nothing. On sample data there is no call.
 */
export function write<T>(
  call: (r: typeof remote) => Promise<T>,
  local: (result?: T) => void,
  fail: (message: string) => void,
) {
  if (!api) return local();
  call(remote).then(local, (e: unknown) => fail(e instanceof Error ? e.message : String(e)));
}

/** `orgId` is "current" for a signed-in person: the control plane takes the organization from the token. */
export async function load(
  client: Client,
  orgId: string,
  viewer?: { name: string; email: string },
  orgs?: OrgMembership[],
): Promise<void> {
  const api = client;
  const [org, projects, agents, audit, tools, clients, members] = await Promise.all([
    api.getOrg(orgId),
    api.listProjects(),
    api.listAgents(),
    api.listAuditEvents({ limit: 100 }),
    api.listMcpTools(),
    api.listMcpClients(),
    api.listMembers(),
  ]);
  const envs = await Promise.all(projects.map((p) => api.listEnvironments(p.id)));
  const grants = (await Promise.all(agents.map((a) => api.listGrants(a.id)))).flat();
  const agentName = new Map(agents.map((a) => [a.id, a.name]));
  const secrets = await Promise.all(
    projects.flatMap((p, i) =>
      envs[i]!.map(async (e) =>
        (await api.listSecrets(p.id, e.id)).map((s): seed.Secret => ({
          id: s.id,
          project: p.name,
          env: e.name,
          name: s.name,
          version: s.version_count,
          updated: secs(s.updated_at),
          lastUsed: null, // the API does not report it
          grants: grants
            .filter((g) => g.secret_id === s.id)
            .map((g) => ({
              agent: agentName.get(g.agent_id) ?? g.agent_id,
              expires: g.expires_at ? secs(g.expires_at) : null,
            })),
        })),
      ),
    ),
  );

  seed.live.on = true;
  projects.forEach((p, i) => {
    ids.project.set(p.name, p.id);
    for (const e of envs[i]!) ids.env.set(`${p.name}/${e.name}`, e.id);
  });
  for (const a of agents) ids.agent.set(a.name, a.id);
  for (const g of grants) ids.grant.set(`${g.secret_id}|${agentName.get(g.agent_id)}`, g.id);
  // The API has no organization-wide environments: every environment belongs to its project.
  put(seed.defaults.envs, []);
  put(
    seed.projects,
    projects.map((p, i) =>
      Object.assign(seed.newProject(p.name), { description: p.description, own: envs[i]!.map((e) => e.name) }),
    ),
  );
  put(seed.secrets, secrets.flat());
  put(
    seed.agents,
    agents.map((a) => ({
      name: a.name,
      description: a.description,
      icon: "s_claude" as const,
      machine: "",
      enrolled: secs(a.created_at),
      lastSeen: secs(a.updated_at), // shortcut: the API has no last-seen time; this is the last change to the agent
    })),
  );
  put(seed.events, audit.items.map(toEvent));
  older = audit.next ?? null;
  // A signed-in person lists every org they belong to (the switcher); the bound one is shown as current.
  const spaces: seed.Workspace[] = orgs?.length
    ? orgs.map((o) => ({ id: o.id, name: o.name, org: !o.personal, sub: o.personal ? "Personal" : o.role }))
    : [{ id: org.id, name: org.name, org: true, sub: org.region }];
  put(seed.workspaces, spaces);
  const here = spaces.findIndex((w) => w.id === org.id);
  seed.live.at = here < 0 ? 0 : here;
  // The viewer first: the console reads the first member as "me". The API names nobody, so a member is shown
  // by email, and the viewer by the name in their token. With the dev org header nobody is the viewer.
  const mine = (m: { email?: string | null }) => Boolean(viewer?.email) && m.email === viewer?.email;
  const people = [...members]
    .sort((x, y) => Number(mine(y)) - Number(mine(x)))
    .map((m) => ({
      name: (mine(m) && viewer?.name) || m.email || "Unknown",
      email: m.email ?? "",
      role: m.role[0]!.toUpperCase() + m.role.slice(1),
      team: "",
      seen: NOW,
      joined: secs(m.created_at),
    }));
  // An organization with no membership rows yet (created before memberships existed) still needs a viewer.
  put(
    seed.members,
    people.length
      ? people
      : [{ name: viewer?.name || "You", email: viewer?.email ?? "", role: "Owner", team: "", seen: NOW }],
  );
  put(seed.sessions, []);
  put(seed.shares, []);
  put(seed.connections, []);
  put(seed.groups, []);
  for (const k of Object.keys(seed.projectMembers)) delete seed.projectMembers[k];

  // The stores copy ./data when their modules are first evaluated, so they are imported only now.
  const [platform, gateway] = await Promise.all([import("./pages/platform-store"), import("./pages/gateway-data")]);
  // The API reports each tool's switch; what kind of tool it is comes from the console's own catalog. The local
  // layer runs in the desktop app and is not in the API, so its catalog rows stay.
  platform.useTools.set((catalog) => [
    ...tools.map((t) => {
      const id = `${t.layer}.${t.tool}`;
      const known = catalog.find((c) => c.id === id);
      return {
        ...known,
        id,
        layer: t.layer,
        name: t.tool,
        about: t.description,
        kind: known?.kind ?? "act",
        on: t.enabled,
      };
    }),
    ...catalog.filter((c) => c.layer === "local"),
  ]);
  platform.useClients.set(
    clients
      .filter((c) => !c.revoked_at)
      .map((c) => ({
        id: c.id,
        app: platform.APPS.find((a) => a === c.client_name) ?? "Other",
        host: "",
        layer: c.layer,
        as: c.principal,
        last: secs(c.last_seen_at),
      })),
  );
  // No endpoint serves these yet. shortcut: allowed hosts stay empty although GET /v1/bindings exists: a binding
  // has no secret names or call counts, which the page shows. Upgrade when the page shows bindings as they are.
  platform.useNotices.set([]);
  platform.useChannels.set([]);
  gateway.useHosts.set([]);
  gateway.useReqs.set([]);
  setApi(client);
}
