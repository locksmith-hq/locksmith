// MCP servers, their tools and the rules on them.
import type {
  AgentMcpAccess,
  McpAccessCheck,
  McpAccessMap,
  McpAccessPreview,
  McpAccessPreviewRequest,
  McpAccessScope,
  McpAccount,
  McpAccountList,
  McpAccountPatch,
  McpCatalogEntry,
  McpProbe,
  McpRegistryList,
  McpRule,
  McpServer,
  McpServerPatch,
  McpServerTool,
  McpToolRisk,
  NewMcpAccountSignIn,
  NewMcpRule,
  NewMcpServer,
  NewMcpSignIn,
  OAuthFlowStarted,
} from "../types";
import type { Http } from "../http";

export interface McpServerCalls {
  /** The servers the org can connect in a few clicks. */
  listMcpCatalog(): Promise<McpCatalogEntry[]>;
  /** Remote servers from the MCP Registry the API mirrors, matching `search`. */
  listMcpRegistry(search?: string, cursor?: string): Promise<McpRegistryList>;
  /** The org's MCP servers. */
  listMcpServers(): Promise<McpServer[]>;
  getMcpServer(serverId: string): Promise<McpServer>;
  /** Owners and admins. */
  createMcpServer(body: NewMcpServer): Promise<McpServer>;
  updateMcpServer(serverId: string, body: McpServerPatch): Promise<McpServer>;
  /** Owners, admins and the server's stewards: the gateway checks the server now; returns it with its new status. */
  checkMcpServerConnection(serverId: string): Promise<McpServer>;
  /** Owners and admins: the gateway tries an address with no credential and says how the server signs in. */
  probeMcpServer(url: string): Promise<McpProbe>;
  /** A custom server's logo: a PNG, JPEG or WebP data URL, or `null` to remove it. Owners and admins only. */
  setMcpServerIcon(serverId: string, icon: string | null): Promise<McpServer>;
  deleteMcpServer(serverId: string): Promise<void>;
  /** The tools the gateway saw on a server. */
  /** Starts signing in to a server being connected; the server is then saved with the finished flow's id. */
  startMcpSignIn(body: NewMcpSignIn): Promise<OAuthFlowStarted>;
  /** The caller's own accounts at a server, and which of their agents use them. */
  listMcpAccounts(serverId: string): Promise<McpAccountList>;
  /** Starts signing in with a new account, or again with one the caller has. */
  startMcpAccountSignIn(serverId: string, body: NewMcpAccountSignIn): Promise<OAuthFlowStarted>;
  updateMcpAccount(serverId: string, accountId: string, body: McpAccountPatch): Promise<McpAccount>;
  deleteMcpAccount(serverId: string, accountId: string): Promise<void>;
  /** The account one of the caller's agents uses; null for the default one. */
  setMcpAgentAccount(serverId: string, agentId: string, accountId: string | null): Promise<void>;
  listMcpServerTools(serverId: string): Promise<McpServerTool[]>;
  reviewMcpTool(serverId: string, tool: string, risk: McpToolRisk): Promise<McpServerTool>;
  listMcpRules(serverId: string): Promise<McpRule[]>;
  createMcpRule(serverId: string, body: NewMcpRule): Promise<McpRule>;
  deleteMcpRule(serverId: string, ruleId: string): Promise<void>;
  /** What one agent would get on each of the server's tools now. */
  checkMcpAccess(serverId: string, agentId: string): Promise<McpAccessCheck>;
  /** What a change to a server's defaults or exceptions would do to every agent, before it is saved. */
  previewMcpAccess(serverId: string, body: McpAccessPreviewRequest): Promise<McpAccessPreview>;
  /** What one agent gets on every server: its own people, a project's people and admins may look. */
  getAgentMcpAccess(agentId: string): Promise<AgentMcpAccess>;
  /** Agents by servers, for every agent (owners and admins), a project's agents, or the caller's own. */
  getMcpAccessMap(scope?: McpAccessScope): Promise<McpAccessMap>;
  /** The rules on every server that name a project, or the caller (themselves, their groups, their agents). */
  listMcpRulesNaming(scope: McpAccessScope): Promise<McpRule[]>;
}

export const mcpServerCalls = ({ c, run }: Http): McpServerCalls => ({
  listMcpCatalog: async () => (await run(c.GET("/v1/mcp-catalog"))).items,
  listMcpRegistry: (search, cursor) =>
    run(
      c.GET("/v1/mcp-registry", {
        params: {
          query: {
            ...(search ? { search } : {}),
            ...(cursor ? { cursor } : {}),
          },
        },
      }),
    ),
  listMcpServers: async () => (await run(c.GET("/v1/mcp-servers"))).items,
  getMcpServer: (server_id) =>
    run(
      c.GET("/v1/mcp-servers/{server_id}", {
        params: { path: { server_id } },
      }),
    ),
  createMcpServer: (body) => run(c.POST("/v1/mcp-servers", { body })),
  updateMcpServer: (server_id, body) =>
    run(
      c.PATCH("/v1/mcp-servers/{server_id}", {
        params: { path: { server_id } },
        body,
      }),
    ),
  checkMcpServerConnection: (server_id) =>
    run(
      c.POST("/v1/mcp-servers/{server_id}/connection-check", {
        params: { path: { server_id } },
      }),
    ),
  probeMcpServer: (url) => run(c.POST("/v1/mcp-servers/probe", { body: { url } })),
  setMcpServerIcon: (server_id, icon) =>
    run(
      c.PUT("/v1/mcp-servers/{server_id}/icon", {
        params: { path: { server_id } },
        body: { icon },
      }),
    ),
  deleteMcpServer: async (server_id) => {
    await run(
      c.DELETE("/v1/mcp-servers/{server_id}", {
        params: { path: { server_id } },
      }),
    );
  },
  startMcpSignIn: (body) => run(c.POST("/v1/mcp-servers/oauth-flows", { body })),
  listMcpAccounts: (server_id) =>
    run(
      c.GET("/v1/mcp-servers/{server_id}/accounts", {
        params: { path: { server_id } },
      }),
    ),
  startMcpAccountSignIn: (server_id, body) =>
    run(
      c.POST("/v1/mcp-servers/{server_id}/accounts/oauth-flows", {
        params: { path: { server_id } },
        body,
      }),
    ),
  updateMcpAccount: (server_id, account_id, body) =>
    run(
      c.PATCH("/v1/mcp-servers/{server_id}/accounts/{account_id}", {
        params: { path: { server_id, account_id } },
        body,
      }),
    ),
  deleteMcpAccount: async (server_id, account_id) => {
    await run(
      c.DELETE("/v1/mcp-servers/{server_id}/accounts/{account_id}", {
        params: { path: { server_id, account_id } },
      }),
    );
  },
  setMcpAgentAccount: async (server_id, agent_id, account_id) => {
    await run(
      c.PUT("/v1/mcp-servers/{server_id}/agents/{agent_id}/account", {
        params: { path: { server_id, agent_id } },
        body: { account_id },
      }),
    );
  },
  listMcpServerTools: async (server_id) =>
    (
      await run(
        c.GET("/v1/mcp-servers/{server_id}/tools", {
          params: { path: { server_id } },
        }),
      )
    ).items,
  reviewMcpTool: (server_id, tool, risk) =>
    run(
      c.PUT("/v1/mcp-servers/{server_id}/tools/{tool}/risk", {
        params: { path: { server_id, tool } },
        body: { risk },
      }),
    ),
  listMcpRules: async (server_id) =>
    (
      await run(
        c.GET("/v1/mcp-servers/{server_id}/rules", {
          params: { path: { server_id } },
        }),
      )
    ).items,
  createMcpRule: (server_id, body) =>
    run(
      c.POST("/v1/mcp-servers/{server_id}/rules", {
        params: { path: { server_id } },
        body,
      }),
    ),
  deleteMcpRule: async (server_id, rule_id) => {
    await run(
      c.DELETE("/v1/mcp-servers/{server_id}/rules/{rule_id}", {
        params: { path: { server_id, rule_id } },
      }),
    );
  },
  checkMcpAccess: async (server_id, agent_id) =>
    (await run(
      c.GET("/v1/mcp-servers/{server_id}/check", {
        params: { path: { server_id }, query: { agent_id } },
      }),
    )) as McpAccessCheck,
  previewMcpAccess: (server_id, body) =>
    run(
      c.POST("/v1/mcp-servers/{server_id}/access-preview", {
        params: { path: { server_id } },
        body,
      }),
    ),
  getAgentMcpAccess: (agent_id) =>
    run(
      c.GET("/v1/mcp-access/agents/{agent_id}", {
        params: { path: { agent_id } },
      }),
    ),
  getMcpAccessMap: ({ projectId, mine } = {}) =>
    run(
      c.GET("/v1/mcp-access/map", {
        params: {
          query: {
            ...(projectId ? { project_id: projectId } : {}),
            ...(mine ? { mine: true } : {}),
          },
        },
      }),
    ),
  listMcpRulesNaming: async ({ projectId, mine }) =>
    (
      await run(
        c.GET("/v1/mcp-rules", {
          params: {
            query: {
              ...(projectId ? { project_id: projectId } : {}),
              ...(mine ? { mine: true } : {}),
            },
          },
        }),
      )
    ).items,
});
