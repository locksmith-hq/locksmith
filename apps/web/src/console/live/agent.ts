// Changes to agents, their grants, sessions and sign-in.
import { api, grantKind, id, identities, ids, setIdentities, iso, type GrantKind } from "./ids";
import {
  buildAgentPlatform,
  buildWorkloadIdentity,
  type AuditFilter,
  type Limits,
  type WorkloadForm,
  type WorkspaceHold,
} from "@locksmith/control-plane-client";
import * as seed from "../data";
import { toSession } from "./views";
import { toAction } from "../session-actions";

export const agentChanges = {
  /** A relay grant, unless `kind` says otherwise (a changed expiry keeps a delegate grant's mode and scope). */
  async grant(secretId: string, agent: string, expires: number | null, kind?: GrantKind) {
    const g = await api!.createGrant(id("agent", agent), {
      secret_id: secretId,
      mode: kind?.mode ?? "relay",
      ...(kind?.scope ? { scope: kind.scope } : {}),
      expires_at: iso(expires),
    });
    ids.grant.set(`${secretId}|${agent}`, g.id);
    grantKind.set(`${secretId}|${agent}`, {
      mode: g.mode ?? kind?.mode ?? "relay",
      scope: g.scope ?? kind?.scope ?? null,
    });
  },
  async revoke(secretId: string, agent: string) {
    await api!.revokeGrant(id("agent", agent), id("grant", `${secretId}|${agent}`));
    ids.grant.delete(`${secretId}|${agent}`);
    grantKind.delete(`${secretId}|${agent}`);
  },
  /** A new expiry. The API cannot change a grant, so it is revoked first: a failure in between leaves less access, never more. */
  async regrant(secretId: string, agent: string, expires: number | null) {
    const kind = grantKind.get(`${secretId}|${agent}`);
    await agentChanges.revoke(secretId, agent);
    await agentChanges.grant(secretId, agent, expires, kind);
  },
  /** Returns the enrollment secret. It is shown once by the caller and kept nowhere else. */
  async createAgent(
    name: string,
    description: string,
    rules: { expires?: number | null; allowedCidrs?: string[] } = {},
  ) {
    const e = await api!.createAgent({
      name,
      description,
      ...(rules.expires ? { expires_at: iso(rules.expires) } : {}),
      ...(rules.allowedCidrs?.length ? { allowed_cidrs: rules.allowedCidrs } : {}),
    });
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
  /** What an authorized app may do: owners and admins only narrow someone else's. */
  async changeClientAccess(
    connection: string,
    levels: Record<string, string>,
    places: { project: string; environment: string }[],
  ) {
    await api!.updateHubConnection(connection, {
      levels: levels as never,
      places: places.map((p) => ({
        project_id: p.project,
        environment_id: p.environment,
      })),
    });
  },
  /** A workload identity: a CI job or cluster workload that signs in as `agent` with its own platform token. */
  async addMachine(f: Omit<WorkloadForm, "agentId"> & { agent: string }) {
    const { agent, ...form } = f;
    const made = await api!.createWorkloadIdentity(buildWorkloadIdentity({ ...form, agentId: id("agent", agent) }));
    ids.machine.set(made.name, made.id);
    setIdentities([...identities, made]);
    return made;
  },
  /**
   * A trusted agent platform. Each `access` item is a project name, or "project/environment" for one environment.
   * Its agents become agents of their own when they first sign in, starting with that access.
   */
  async addPlatform(f: { name: string; issuer: string; workspace?: string; organization?: string; access: string[] }) {
    const made = await api!.createWorkloadIdentity(
      buildAgentPlatform({
        name: f.name,
        issuer: f.issuer,
        workspace: f.workspace,
        organization: f.organization,
        access: f.access.map((a) => {
          const [project, ...env] = a.split("/");
          return env.length
            ? {
                projectId: id("project", project!),
                environmentId: id("env", a),
              }
            : { projectId: id("project", project!) };
        }),
      }),
    );
    ids.machine.set(made.name, made.id);
    setIdentities([...identities, made]);
    return made;
  },
  async revokeMachine(name: string) {
    await api!.deleteWorkloadIdentity(id("machine", name));
    ids.machine.delete(name);
    setIdentities(identities.filter((w) => w.name !== name));
  },
  /** How the audit log names these agents, for its actor filter (which takes 50 at most). */
  agentRefs(names: string[]): string[] {
    return names.flatMap((n) => (ids.agent.has(n) ? [`agent:${ids.agent.get(n)}`] : [])).slice(0, 50);
  },
  /** One session at any age (the session page). A session the reader may not see is an error. */
  async session(id: string): Promise<seed.Session> {
    return toSession(await api!.getAgentSession(id));
  },
  /** One page of what the agent did in the session (its gateway events) matching `filter`, newest first. */
  async sessionActions(id: string, filter: AuditFilter, cursor: string | null) {
    const page = await api!.listAuditEvents({
      cursor,
      limit: 100,
      filter: { ...filter, session: [id] },
    });
    return { actions: page.items.map(toAction), next: page.next ?? null };
  },
  /** One page of the agents' database sessions (opened, closed and refused), newest first. */
  async databaseSessionEvents(cursor: string | null) {
    const page = await api!.listAuditEvents({
      cursor,
      limit: 100,
      filter: { kind: ["db.session.*"] },
    });
    return { events: page.items, next: page.next ?? null };
  },
  /** The agent sessions of the last day (live ones first on the page), as the gateway last reported them. */
  async sessions(): Promise<seed.Session[]> {
    return (await api!.listAgentSessions()).map(toSession);
  },
  /** Revokes the sessions' tokens (the gateway refuses them within 10 seconds), then reads the sessions again. */
  async revokeSessions(ids: string[], all: boolean): Promise<seed.Session[]> {
    if (all) await api!.revokeAllAgentSessions();
    else for (const id of ids) await api!.revokeAgentSession(id);
    return agentChanges.sessions();
  },
  /** Blocks an agent until a time or until unblocked; answers when the block ends. */
  async blockAgent(name: string, end: { until: string } | { duration: "indefinite" }) {
    return api!.blockAgent(id("agent", name), end);
  },
  /** Puts limits on what an agent may call, or takes them off with `null`; answers the limits now on it. */
  async setAgentLimits(name: string, limits: Limits | null) {
    return (await api!.setAgentLimits(id("agent", name), limits)).limits;
  },
  /** Ends an agent's block now. */
  async unblockAgent(name: string) {
    return api!.unblockAgent(id("agent", name));
  },
  /**
   * Pauses or resumes every agent of the workspace. Answers what the server says now, with the holds read again: a
   * resume leaves agents stopped while another hold stops them (an admin freeze, a billing suspension).
   */
  async pauseAgents(paused: boolean): Promise<{ paused: boolean; holds: WorkspaceHold[] }> {
    // An API older than workspace holds answers none: keep what the console had.
    const reread = async () => {
      seed.holds.items = await Promise.resolve()
        .then(() => api!.listHolds())
        .catch(() => seed.holds.items);
    };
    try {
      seed.agentPause.on = await api!.setAgentPause(paused);
    } catch (e) {
      // A refusal (423: a billing or licence hold stops agents) may come from a hold placed after the page loaded:
      // read the holds again so the pill stops offering Resume.
      await reread();
      throw e;
    }
    await reread();
    return { paused: seed.agentPause.on, holds: seed.holds.items };
  },
  /** Places or changes an admin hold (`admin.*`); answers the workspace's live holds. */
  async placeHold(key: string, stops: string[], reason: string): Promise<WorkspaceHold[]> {
    seed.holds.items = await api!.placeHold(key, { stops, reason });
    return seed.holds.items;
  },
  /**
   * The workspace's live holds, read again. A hold placed or lifted while the page is open (by billing, a quarantine,
   * another admin) shows up without a reload. Undefined when the API did not answer (an API older than workspace
   * holds, or a failed read): the console then keeps what it shows, the agents pause included.
   */
  async holds(): Promise<WorkspaceHold[] | undefined> {
    const now = await Promise.resolve()
      .then(() => api!.listHolds())
      .catch(() => undefined);
    if (now) seed.holds.items = now;
    return now;
  },
  /** Lifts an admin hold; answers the workspace's live holds. */
  async liftHold(key: string): Promise<WorkspaceHold[]> {
    await api!.liftHold(key);
    seed.holds.items = await api!.listHolds();
    return seed.holds.items;
  },
  /** Whether every member's desktop app keeps agent hooks on. */
  agentHooks: () => api!.getAgentHooks(),
  /** Keeps them on, or leaves it to each member (owners and admins). */
  setAgentHooks: (required: boolean) => api!.setAgentHooks(required),
  /** How long an MCP client's agent sign-in lasts here. */
  agentSignIn: () => api!.getAgentSignIn(),
  /** Picks the agent sign-in length in days (owners and admins); answers what the server keeps. */
  setAgentSignIn: (days: number) => api!.setAgentSignIn(days),
};
