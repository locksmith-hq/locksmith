// Real data for the console. `load` reads the control plane once, before the first render, and replaces the sample
// rows in ./data with what it returns; the pages keep reading ./data. Sample rows for things the API cannot serve
// yet (groups, sharing, integrations) are removed, so nothing invented sits next to real data.
// shortcut: read once per page load. Changes go through `write`; an action that is not wired to it yet still
// changes only the page's own copy.
import {
  buildWorkloadIdentity,
  type AgentSession,
  type AuditEvent,
  type Client,
  type Notification,
  type NotificationChannels,
  type NotificationRule,
  type SealKey,
  type WorkloadForm,
  type WorkloadIdentity,
} from "@locksmith/control-plane-client";
import { buildAuditExport } from "./audit-export";
import * as seed from "./data";
import { hostsFrom, requestsFrom } from "./pages/gateway-live";
import { live } from "./paid";
import { PLAN_LIMIT, setLivePlan } from "./plans";
import { NOW } from "./time";

const secs = (iso: string) => Math.floor(Date.parse(iso) / 1000);
const put = <T>(into: T[], rows: T[]) => void into.splice(0, into.length, ...rows);

/** One of the signed-in person's organizations, as `GET /v1/orgs` lists them. */
export interface OrgChoice {
  id: string;
  name: string;
  personal: boolean;
  role: string;
}
const ORG_KEY = "locksmith.org";
const cap = (role: string) => role[0]!.toUpperCase() + role.slice(1);
let orgs: OrgChoice[] = [];
let chosen = -1;
// The organization the console is showing, for the calls that name it in their path.
let currentOrg = "";

/** Remembers, in this browser only, which organization to open next time. An id is not a secret. */
export function rememberOrg(orgId: string) {
  try {
    localStorage.setItem(ORG_KEY, orgId);
  } catch {
    // Storage can be blocked; the console then opens the personal organization.
  }
}
/** The organization to open: the one this browser last chose if the person is still in it, else their personal one. */
export function chooseOrg(list: OrgChoice[]): OrgChoice | undefined {
  let want: string | null = null;
  try {
    want = localStorage.getItem(ORG_KEY);
  } catch {
    // As above.
  }
  return list.find((o) => o.id === want) ?? list.find((o) => o.personal) ?? list[0];
}
/** Opens the console again on fresh data: everything is read once per page load. */
function reopen() {
  location.hash = "#/home";
  location.reload();
}
/** The workspace the console opens on: the chosen organization, or the sample data's organization. */
export const startWorkspace = () => (chosen >= 0 ? chosen : seed.workspaces.length > 1 ? 1 : 0);
/**
 * Opens another of the person's organizations: the page reloads on its data, since everything is read once
 * per page load. False on sample data, where the caller keeps its own behaviour.
 */
export function switchOrg(i: number): boolean {
  const o = orgs[i];
  if (!o) return false;
  rememberOrg(o.id);
  reopen();
  return true;
}

let api: Client | undefined;
const setApi = (c: Client) => {
  api = c;
  // What a paid page may use of the connection (paid.ts): the same token and workspace, and the API's ids.
  live.send = c.send;
  live.id = (kind, key) => ids[kind].get(key);
};
// The console names things (a project, an agent); the API wants their ids.
const ids = {
  project: new Map<string, string>(),
  env: new Map<string, string>(),
  agent: new Map<string, string>(),
  grant: new Map<string, string>(),
  // By email: the page knows people and invites by their address.
  member: new Map<string, string>(),
  invite: new Map<string, string>(),
  machine: new Map<string, string>(),
};
// Workload identities (the Machines page), as the control plane lists them; empty on sample data.
let identities: WorkloadIdentity[] = [];
/** The organization's workload identities. The Machines page reads them once per project it opens. */
export const workloadIdentities = (): readonly WorkloadIdentity[] => identities;
/** The agents the console knows on the control plane, including those created since the page loaded. */
export const agentNames = () => [...ids.agent.keys()];
/** The console's name for an agent id, or the id itself for an agent it does not know. */
export const agentNameOf = (agentId: string) => [...ids.agent].find(([, v]) => v === agentId)?.[0] ?? agentId;
const orgRole = (role: string) => {
  const r = role.toLowerCase();
  if (r !== "owner" && r !== "admin" && r !== "member") throw new Error(`The control plane has no role named ${role}.`);
  return r;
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

/**
 * The seal-key signer's public key, built into the console (`VITE_SEAL_VERIFYING_KEY`). It is never taken from the
 * API: a key the API serves is trusted only if this key signed it.
 */
function pinnedSealKey(): string {
  const k = import.meta.env["VITE_SEAL_VERIFYING_KEY"] as string | undefined;
  if (!k) throw new Error("This console was built without a seal verifying key, so it cannot encrypt a value.");
  return k;
}

async function writeSealed(
  pid: string,
  eid: string,
  secretId: string,
  version: number,
  value: string,
  verifyingKey: string,
  key: SealKey,
) {
  // Loaded on first use: the sealing code is WebAssembly that most pages never need.
  const { sealValue } = await import("@locksmith/seal");
  const sealed = await sealValue({ value, verifyingKey, key, environmentId: eid, secretId, version });
  const v = await api!.createSealedVersion(pid, eid, secretId, { version, key_id: key.key_id, ...sealed });
  return v.version;
}

/** An agent token lives 15 minutes (`ls_agent_token::DEFAULT_TTL`). */
const TOKEN_SECS = 900;

/**
 * A live session as the Sessions page shows it. The slug is the secret the session uses (its project, environment and
 * name come from the secrets already loaded), or `agent` for the agent MCP endpoint.
 * shortcut: the API reports when the gateway first saw the token, not when it expires, so the expiry shown is that
 * time plus a token's lifetime: never earlier than the real one, at most a few minutes later. Upgrade when the
 * gateway reports the token's `exp`.
 */
function toSession(s: AgentSession): seed.Session {
  const secret = seed.secrets.find((x) => x.id === s.slug);
  const started = secs(s.started_at);
  return {
    id: s.id,
    agent: s.agent_name,
    project: secret?.project ?? "",
    env: secret?.env ?? "",
    secrets: [secret?.name ?? (s.kind === "mcp" ? "Agent MCP" : "A secret you cannot see")],
    started,
    expires: started + TOKEN_SECS,
    state: "active",
    kind: s.kind,
  };
}

/** Every audit event of the organization, newest first, read page by page. */
async function allAuditEvents(): Promise<AuditEvent[]> {
  const out: AuditEvent[] = [];
  let cursor: string | null = null;
  do {
    const page = await api!.listAuditEvents({ cursor, limit: 100 });
    out.push(...page.items);
    cursor = page.next ?? null;
  } while (cursor);
  return out;
}

/** The changes the console can make through the API, by the names the pages use. */
export const remote = {
  /** The API gives a new project a copy of the workspace's default environments; learn their ids. */
  async createProject(name: string): Promise<seed.DefaultEnv[]> {
    const pid = (await api!.createProject({ name })).id;
    ids.project.set(name, pid);
    const envs = await api!.listEnvironments(pid);
    for (const e of envs) ids.env.set(`${name}/${e.name}`, e.id);
    return envs.map((e) => ({ name: e.name, production: e.production }));
  },
  async createEnv(project: string, env: string) {
    ids.env.set(`${project}/${env}`, (await api!.createEnvironment(id("project", project), { name: env })).id);
  },
  /** Tags an environment production, or takes the tag off. */
  async setProduction(project: string, env: string, production: boolean) {
    await api!.updateEnvironment(id("project", project), id("env", `${project}/${env}`), { production });
  },
  /** The workspace's list for new projects (owners and admins). Existing projects keep their environments. */
  async setDefaultEnvs(envs: seed.DefaultEnv[]) {
    await api!.setDefaultEnvironments(envs);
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
  /** Creates a team organization owned by the signed-in person, and opens it. */
  async createOrg(name: string) {
    rememberOrg((await api!.createOrg(name)).id);
    reopen();
  },
  async renameOrg(name: string) {
    await api!.renameOrg(currentOrg, name);
  },
  /** The workspace's icon as an image data URL, or null to remove it (owners and admins). */
  async setIcon(icon: string | null) {
    await api!.setOrgIcon(icon);
  },
  /** Deletes the organization the console is showing (the control plane refuses while it holds secrets), then opens the personal one. */
  async deleteOrg() {
    await api!.deleteOrg(currentOrg);
    try {
      localStorage.removeItem(ORG_KEY);
    } catch {
      // Storage can be blocked; the deleted id then simply matches nothing next time.
    }
    reopen();
  },
  /** Returns the invite's token. It is shown once, in a link, and kept nowhere else. */
  async invite(email: string, role: string) {
    const made = await api!.createInvite(email, orgRole(role));
    ids.invite.set(email, made.invite.id);
    return made.token;
  },
  async cancelInvite(email: string) {
    await api!.revokeInvite(id("invite", email));
    ids.invite.delete(email);
  },
  async setRole(email: string, role: string) {
    await api!.setMemberRole(id("member", email), orgRole(role));
  },
  async removeMember(email: string) {
    await api!.removeMember(id("member", email));
    ids.member.delete(email);
  },
  /** A workload identity: a CI job or cluster workload that signs in as `agent` with its own platform token. */
  async addMachine(f: Omit<WorkloadForm, "agentId"> & { agent: string }) {
    const { agent, ...form } = f;
    const made = await api!.createWorkloadIdentity(buildWorkloadIdentity({ ...form, agentId: id("agent", agent) }));
    ids.machine.set(made.name, made.id);
    identities = [...identities, made];
    return made;
  },
  async revokeMachine(name: string) {
    await api!.deleteWorkloadIdentity(id("machine", name));
    ids.machine.delete(name);
    identities = identities.filter((w) => w.name !== name);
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
  /**
   * A new secret with its first version. The value is sealed in this browser to the environment's key, after that
   * key's signature checks out against the pinned signer, so the API only ever receives ciphertext. The secret's id
   * is part of what is sealed, so its metadata is created first; if sealing or the write then fails, it is deleted
   * again so no empty secret is left behind. Returns the new secret's id.
   */
  async addSecret(project: string, env: string, name: string, value: string) {
    const pid = id("project", project);
    const eid = id("env", `${project}/${env}`);
    const verifyingKey = pinnedSealKey();
    const key = await api!.getSealKey(pid, eid);
    const s = await api!.createSecret(pid, eid, { name });
    try {
      await writeSealed(pid, eid, s.id, 1, value, verifyingKey, key);
    } catch (e) {
      await api!.deleteSecret(pid, eid, s.id).catch(() => undefined);
      throw e;
    }
    return s.id;
  },
  /** The next version of a secret, sealed in this browser the same way. Returns its number. */
  async newVersion(project: string, env: string, secretId: string, current: number, value: string) {
    const pid = id("project", project);
    const eid = id("env", `${project}/${env}`);
    const verifyingKey = pinnedSealKey();
    const key = await api!.getSealKey(pid, eid);
    return writeSealed(pid, eid, secretId, current + 1, value, verifyingKey, key);
  },
  /** The control plane keeps a deleted secret until the retention purge; no read returns it again. */
  async deleteSecret(project: string, env: string, secretId: string) {
    await api!.deleteSecret(id("project", project), id("env", `${project}/${env}`), secretId);
    for (const k of ids.grant.keys()) if (k.startsWith(`${secretId}|`)) ids.grant.delete(k);
  },
  /** Appends the next page of older audit events to the list. */
  async olderEvents() {
    const page = await api!.listAuditEvents({ cursor: older, limit: 100 });
    seed.events.push(...page.items.map(toEvent));
    older = page.next ?? null;
  },
  /** The whole ledger as an export file (every page, oldest first) with the newest signed checkpoint. */
  async exportAudit() {
    const [status, events] = await Promise.all([api!.auditStatus(), allAuditEvents()]);
    return buildAuditExport(currentOrg, events, status, new Date());
  },
  /** The live agent sessions now, as the gateway last reported them. */
  async sessions(): Promise<seed.Session[]> {
    return (await api!.listAgentSessions()).map(toSession);
  },
  /** Revokes the sessions' tokens (the gateway refuses them within 10 seconds), then reads what is still live. */
  async revokeSessions(ids: string[], all: boolean): Promise<seed.Session[]> {
    if (all) await api!.revokeAllAgentSessions();
    else for (const id of ids) await api!.revokeAgentSession(id);
    return remote.sessions();
  },
  /** Pauses or resumes every agent of the workspace. */
  async pauseAgents(paused: boolean) {
    seed.agentPause.on = await api!.setAgentPause(paused);
  },
  /** Marks one notification read, or all of them; the store follows once the API agreed. */
  async readNotices(id?: string) {
    await api!.markNotificationsRead(id);
  },
  /** The org's rules and channels, for Notifications > Rules (owners and admins). */
  async notificationSettings(): Promise<{ rules: NotificationRule[]; channels: NotificationChannels }> {
    const [rules, channels] = await Promise.all([api!.getNotificationRules(), api!.getNotificationChannels()]);
    return { rules, channels };
  },
  async setNotificationRule(rule: NotificationRule): Promise<NotificationRule[]> {
    return api!.setNotificationRules([rule]);
  },
  async setEmailAlerts(enabled: boolean): Promise<NotificationChannels> {
    return api!.setEmailAlerts(enabled);
  },
  async sendTestEmail(): Promise<"queued" | "unavailable"> {
    const state = await api!.sendTestEmail();
    // The server sends what is due when the inbox is next read: read it now, so the email goes out at once.
    await refreshNotices();
    return state;
  },
  /** For an action no endpoint serves: it refuses, so the console never says it saved what it did not. */
  async unsupported(what: string): Promise<never> {
    throw new Error(`${what} is not connected to the control plane yet.`);
  },
};

/** A notification as the console's stores keep it. The words come from the API, the same as the email's. */
function toNotice(n: Notification) {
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

/** Reads the inbox again and replaces the bell's and the inbox's rows. A failed read keeps what is shown. */
async function refreshNotices(): Promise<void> {
  if (!api) return;
  try {
    const page = await api.listNotifications();
    const { useNotices } = await import("./pages/platform-store");
    useNotices.set(page.items.map(toNotice));
  } catch {
    // The next poll tries again; the bell keeps its rows meanwhile.
  }
}

/** How often an open console reads the inbox. Each read also delivers what email is due. */
const NOTICE_POLL_MS = 30_000;
let polling: ReturnType<typeof setInterval> | undefined;
/**
 * Reads the inbox every 30 seconds while the page is visible, and at once when it comes back into view. A console
 * left in a background tab reads nothing, so the API (and its database) can sleep.
 */
function pollNotices(): void {
  if (polling || typeof document === "undefined") return;
  polling = setInterval(() => {
    if (document.visibilityState === "visible") void refreshNotices();
  }, NOTICE_POLL_MS);
  document.addEventListener("visibilitychange", () => {
    if (document.visibilityState === "visible") void refreshNotices();
  });
}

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
  call(remote).then(local, (e: unknown) => fail(failure(e)));
}

/** What a failed change tells the user. A plan's limit says so, and where to go past it. */
function failure(e: unknown): string {
  const problem = (e as { problem?: { type?: string } } | null)?.problem;
  const message = e instanceof Error ? e.message : String(e);
  return problem?.type === PLAN_LIMIT ? `${message}. Upgrade to add more (Plan and billing).` : message;
}

/** `orgId` is "current" for a signed-in person: the control plane takes the organization from the token. */
export async function load(
  client: Client,
  orgId: string,
  viewer?: { name: string; email: string },
  own?: { orgs: OrgChoice[]; chosen: OrgChoice },
): Promise<void> {
  const api = client;
  const [
    org,
    projects,
    agents,
    audit,
    tools,
    clients,
    members,
    workloads,
    defaultEnvs,
    sessions,
    paused,
    icon,
    bindings,
    reach,
  ] = await Promise.all([
    api.getOrg(orgId),
    api.listProjects(),
    api.listAgents(),
    api.listAuditEvents({ limit: 100 }),
    api.listMcpTools(),
    api.listMcpClients(),
    api.listMembers(),
    api.listWorkloadIdentities(),
    api.listDefaultEnvironments(),
    api.listAgentSessions(),
    api.getAgentPause(),
    api.getOrgIcon(),
    api.listBindings(),
    api.projectRoles(),
  ]);
  // The plan is not needed to open the console either: an API that cannot answer leaves it on Free with no limits,
  // and the API still enforces whatever the plan says.
  setLivePlan(
    await Promise.resolve()
      .then(() => api.entitlements())
      .catch(() => null),
  );
  // The inbox is not needed to open the console: a failed read shows an empty bell, and the next poll tries again.
  const notices = await Promise.resolve()
    .then(() => api.listNotifications())
    .catch(() => null);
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
  currentOrg = org.id;
  projects.forEach((p, i) => {
    ids.project.set(p.name, p.id);
    for (const e of envs[i]!) ids.env.set(`${p.name}/${e.name}`, e.id);
  });
  for (const a of agents) ids.agent.set(a.name, a.id);
  identities = workloads;
  for (const w of workloads) ids.machine.set(w.name, w.id);
  for (const g of grants) ids.grant.set(`${g.secret_id}|${agentName.get(g.agent_id)}`, g.id);
  put(seed.defaults.envs, defaultEnvs);
  put(
    seed.projects,
    projects.map((p, i) =>
      Object.assign(
        seed.newProject(
          p.name,
          envs[i]!.map((e) => ({ name: e.name, production: e.production })),
        ),
        { description: p.description },
      ),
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
  // Every organization the person is in, so the switcher can offer them; with the dev org header, just this one.
  if (own) {
    orgs = own.orgs;
    chosen = own.orgs.indexOf(own.chosen);
    put(
      seed.workspaces,
      own.orgs.map((o) => ({ name: o.name, org: !o.personal, sub: o.personal ? "Personal" : cap(o.role) })),
    );
  } else put(seed.workspaces, [{ name: org.name, org: true, sub: org.region }]);
  // The workspace on screen carries what the control plane keeps for it beyond its name.
  const shown = seed.workspaces[own ? chosen : 0];
  if (shown) Object.assign(shown, { icon: icon ?? undefined, region: org.region });
  // The viewer first: the console reads the first member as "me". The API names nobody, so a member is shown
  // by email, and the viewer by the name in their token. With the dev org header nobody is the viewer.
  const mine = (m: { email?: string | null }) => Boolean(viewer?.email) && m.email === viewer?.email;
  // Invites need a signed-in owner or admin: the API refuses the list to a member, and with the dev org header.
  // Asking anyway would stop a member's console from opening at all.
  const now = Date.now();
  const role = own?.chosen.role ?? "owner";
  const invites =
    viewer && (role === "owner" || role === "admin")
      ? (await api.listInvites()).filter((i) => !i.accepted_at && !i.revoked_at && Date.parse(i.expires_at) > now)
      : [];
  for (const m of members) if (m.email) ids.member.set(m.email, m.user_id);
  for (const i of invites) ids.invite.set(i.email, i.id);
  const pending = invites.map((i) => ({
    name: i.email.split("@")[0]!,
    email: i.email,
    role: cap(i.role),
    team: "",
    seen: NOW,
    invited: true,
  }));
  const people = [...members]
    .sort((x, y) => Number(mine(y)) - Number(mine(x)))
    .map((m) => ({
      name: (mine(m) && viewer?.name) || m.email || "Unknown",
      email: m.email ?? "",
      role: cap(m.role),
      team: "",
      seen: NOW,
      joined: secs(m.created_at),
    }));
  // An organization with no membership rows yet (created before memberships existed) still needs a viewer.
  put(
    seed.members,
    people.length
      ? [...people, ...pending]
      : [{ name: viewer?.name || "You", email: viewer?.email ?? "", role: "Owner", team: "", seen: NOW }, ...pending],
  );
  // After the secrets: a session names the secret it uses.
  put(seed.sessions, sessions.map(toSession));
  seed.agentPause.on = paused;
  put(seed.shares, []);
  put(seed.connections, []);
  put(seed.groups, []);
  for (const k of Object.keys(seed.projectMembers)) delete seed.projectMembers[k];
  // The viewer's own project roles, as the API enforces them. The open build makes every member a project admin;
  // with groups and project roles (Team) a member opens only the projects they were added to.
  if (viewer?.email) {
    const rank = { viewer: 1, developer: 2, admin: 3 } as const;
    projects.forEach((p) => {
      const one = reach.projects.find((x) => x.project_id === p.id)?.role;
      const best = [reach.everywhere, one].reduce<keyof typeof rank | null | undefined>(
        (a, b) => (!a ? b : !b ? a : rank[a] >= rank[b] ? a : b),
        undefined,
      );
      if (best) seed.projectMembers[p.name] = { [viewer.email]: cap(best) as seed.ProjectRole };
    });
  }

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
  // Allowed hosts are the gateway's bindings, and its request log is the ledger's relay events (the page read so
  // far). shortcut: the log holds the events loaded with the page (the newest 100), not the whole ledger.
  const secretName = new Map(seed.secrets.map((x) => [x.id, x.name]));
  const reqs = requestsFrom(
    audit.items,
    (a) => agentName.get(a) ?? a,
    (x) => secretName.get(x) ?? "A removed secret",
  );
  gateway.useReqs.set(reqs);
  gateway.useHosts.set(hostsFrom(bindings, reqs, NOW));
  platform.useNotices.set((notices ?? { items: [] }).items.map(toNotice));
  platform.useChannels.set([]);
  setApi(client);
  pollNotices();
}
