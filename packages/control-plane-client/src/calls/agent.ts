// What agents are, what they were granted, and their sessions.
import type {
  Agent,
  AgentBlock,
  AgentEnrollment,
  AgentGrant,
  AgentHooks,
  AgentProfileList,
  AgentSession,
  AgentSignIn,
  HubConnection,
  HubConnectionPatch,
  Limits,
  McpClient,
  McpLayer,
  McpToolSetting,
  NewAgent,
  NewAgentGrant,
  NewWorkloadIdentity,
  WorkloadIdentity,
} from "../types";
import type { Http } from "../http";
import { paginate } from "@locksmith/sdk";

export interface AgentCalls {
  listAgents(): Promise<Agent[]>;
  createAgent(body: NewAgent): Promise<AgentEnrollment>;
  deleteAgent(id: string): Promise<void>;
  rotateEnrollment(id: string): Promise<AgentEnrollment>;
  listGrants(agentId: string): Promise<AgentGrant[]>;
  /** The grants of every agent, in a few large pages. */
  listAllGrants(): Promise<AgentGrant[]>;
  createGrant(agentId: string, body: NewAgentGrant): Promise<AgentGrant>;
  revokeGrant(agentId: string, grantId: string): Promise<void>;
  listWorkloadIdentities(): Promise<WorkloadIdentity[]>;
  createWorkloadIdentity(body: NewWorkloadIdentity): Promise<WorkloadIdentity>;
  deleteWorkloadIdentity(id: string): Promise<void>;
  /** Every MCP tool of both layers with its default and the org's switch. */
  listMcpTools(): Promise<McpToolSetting[]>;
  /** Turn one MCP tool on or off. Enforced server-side: a client cannot list or call an off tool. */
  setMcpTool(layer: McpLayer, tool: string, enabled: boolean): Promise<McpToolSetting>;
  /** MCP clients that signed in, revoked ones included. */
  listMcpClients(): Promise<McpClient[]>;
  /** Revoke a client by its row `id` (not the OAuth `client_id`). Idempotent. */
  revokeMcpClient(id: string): Promise<McpClient>;
  /** The apps people authorized on the hub MCP: your own, or everyone's for an owner or admin. */
  listHubConnections(): Promise<HubConnection[]>;
  /** Narrow (or, for your own, change) what an authorized app may do. */
  updateHubConnection(id: string, body: HubConnectionPatch): Promise<HubConnection>;
  /** The org's live agent sessions (T8), most recently seen first. */
  listAgentSessions(): Promise<AgentSession[]>;
  /** One session at any age (the session page); a member reads only their own agents' sessions. */
  getAgentSession(id: string): Promise<AgentSession>;
  /** What Locksmith knows about each agent: whose it is, its client, where and how much it is used. */
  listAgentProfiles(): Promise<AgentProfileList>;
  /** Revoke one session: the gateway refuses its tokens within 10 seconds. */
  revokeAgentSession(id: string): Promise<void>;
  /**
   * Blocks an agent for a preset length, until a time (`until`, ISO, at most a year away) or until unblocked: its live
   * sessions end and the gateway refuses its every call within 10 seconds; it keeps its sign-in.
   */
  blockAgent(agentId: string, end: { duration: "1h" | "24h" | "indefinite" } | { until: string }): Promise<AgentBlock>;
  /** Ends an agent's block now. */
  unblockAgent(agentId: string): Promise<AgentBlock>;
  /** Puts limits on every call the agent relays, or takes them off with `null`. */
  setAgentLimits(agentId: string, limits: Limits | null): Promise<Agent>;
  /** Revoke every live session; returns how many. Agents keep their grants. */
  revokeAllAgentSessions(): Promise<number>;
  /** Whether every agent of the org is paused. */
  getAgentPause(): Promise<boolean>;
  /** Pause or resume every agent of the org. */
  setAgentPause(paused: boolean): Promise<boolean>;
  /** The holds on the workspace now; empty when nothing is held. */
  /** How long an MCP client's agent sign-in lasts in this workspace, counted from the sign-in. */
  getAgentSignIn(): Promise<AgentSignIn>;
  /** Pick the agent sign-in length (30, 60, 90, 180 or 365 days; owners and admins). Applies to the next sign-in. */
  setAgentSignIn(days: number): Promise<AgentSignIn>;
  /** Whether every member's desktop app keeps agent hooks on. */
  getAgentHooks(): Promise<AgentHooks>;
  /** Keep agent hooks on for every member, or leave it to each of them (owners and admins). */
  setAgentHooks(required: boolean): Promise<AgentHooks>;
}

export const agentCalls = ({ all, c, q, run }: Http): AgentCalls => ({
  listAgents: () => all((cursor) => run(c.GET("/v1/agents", { params: { query: q(cursor) } }))),
  createAgent: (body) => run(c.POST("/v1/agents", { body })),
  deleteAgent: (agent_id) => run(c.DELETE("/v1/agents/{agent_id}", { params: { path: { agent_id } } })),
  rotateEnrollment: (agent_id) =>
    run(
      c.POST("/v1/agents/{agent_id}/enrollment-secret", {
        params: { path: { agent_id } },
      }),
    ),
  listGrants: (agent_id) =>
    all((cursor) =>
      run(
        c.GET("/v1/agents/{agent_id}/grants", {
          params: { path: { agent_id }, query: q(cursor) },
        }),
      ),
    ),
  listAllGrants: () => all((cursor) => run(c.GET("/v1/agent-grants", { params: { query: q(cursor) } }))),
  createGrant: (agent_id, body) =>
    run(
      c.POST("/v1/agents/{agent_id}/grants", {
        params: { path: { agent_id } },
        body,
      }),
    ),
  revokeGrant: (agent_id, grant_id) =>
    run(
      c.DELETE("/v1/agents/{agent_id}/grants/{grant_id}", {
        params: { path: { agent_id, grant_id } },
      }),
    ),
  listMcpTools: async () => (await run(c.GET("/v1/mcp/tools"))).items,
  listWorkloadIdentities: () =>
    all((cursor) => run(c.GET("/v1/workload-identities", { params: { query: q(cursor) } }))),
  createWorkloadIdentity: (body) => run(c.POST("/v1/workload-identities", { body })),
  deleteWorkloadIdentity: (id) => run(c.DELETE("/v1/workload-identities/{id}", { params: { path: { id } } })),
  setMcpTool: (layer, tool, enabled) =>
    run(
      c.PUT("/v1/mcp/tools/{layer}/{tool}", {
        params: { path: { layer, tool } },
        body: { enabled },
      }),
    ),
  listMcpClients: () => all((cursor) => run(c.GET("/v1/mcp/clients", { params: { query: q(cursor) } }))),
  revokeMcpClient: (client_row_id) =>
    run(
      c.POST("/v1/mcp/clients/{client_row_id}/revoke", {
        params: { path: { client_row_id } },
      }),
    ),
  listHubConnections: async () => (await run(c.GET("/v1/mcp/connections"))).items,
  updateHubConnection: (connection_id, body) =>
    run(
      c.PATCH("/v1/mcp/connections/{connection_id}", {
        params: { path: { connection_id } },
        body,
      }),
    ),
  listAgentSessions: async () => (await run(c.GET("/v1/agent-sessions"))).items,
  getAgentSession: (session_id) =>
    run(
      c.GET("/v1/agent-sessions/{session_id}", {
        params: { path: { session_id } },
      }),
    ),
  listAgentProfiles: async () => {
    const items: AgentProfileList["items"] = [];
    let network = false;
    for await (const p of paginate((cursor) => run(c.GET("/v1/agent-profiles", { params: { query: q(cursor) } })))) {
      items.push(...p.items);
      network = p.network;
    }
    return { items, network };
  },
  revokeAgentSession: async (session_id) => {
    await run(
      c.POST("/v1/agent-sessions/{session_id}/revoke", {
        params: { path: { session_id } },
      }),
    );
  },
  blockAgent: (agent_id, end) =>
    run(
      c.PUT("/v1/agents/{agent_id}/block", {
        params: { path: { agent_id } },
        body: end,
      }),
    ),
  unblockAgent: (agent_id) =>
    run(
      c.DELETE("/v1/agents/{agent_id}/block", {
        params: { path: { agent_id } },
      }),
    ),
  setAgentLimits: (agent_id, limits) =>
    run(
      c.PUT("/v1/agents/{agent_id}/limits", {
        params: { path: { agent_id } },
        body: { limits },
      }),
    ),
  revokeAllAgentSessions: async () => (await run(c.POST("/v1/agent-sessions/revoke-all"))).revoked,
  getAgentPause: async () => (await run(c.GET("/v1/orgs/current/agent-pause"))).paused,
  setAgentPause: async (paused) => (await run(c.PUT("/v1/orgs/current/agent-pause", { body: { paused } }))).paused,
  getAgentHooks: () => run(c.GET("/v1/orgs/current/agent-hooks")),
  setAgentHooks: (required) => run(c.PUT("/v1/orgs/current/agent-hooks", { body: { required } })),
  getAgentSignIn: () => run(c.GET("/v1/orgs/current/agent-sign-in")),
  setAgentSignIn: (days) => run(c.PUT("/v1/orgs/current/agent-sign-in", { body: { days } })),
});
