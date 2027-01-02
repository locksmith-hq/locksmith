// MCP servers, their tools and rules.
import { api } from "./ids";
import type {
  AuditFilter,
  McpAccessPreviewRequest,
  McpAccessScope,
  McpAccountPatch,
  McpRule,
  McpServerPatch,
  McpToolRisk,
  NewMcpAccountSignIn,
  NewMcpRule,
  NewMcpServer,
  NewMcpSignIn,
} from "@locksmith/control-plane-client";

export const mcpChanges = {
  /** MCP servers (the gateway's access model): the catalog, the org's servers, their tools, rules and a check. */
  listMcpCatalog() {
    return api!.listMcpCatalog();
  },
  listMcpRegistry(search?: string, cursor?: string) {
    return api!.listMcpRegistry(search, cursor);
  },
  listMcpServers() {
    return api!.listMcpServers();
  },
  getMcpServer(serverId: string) {
    return api!.getMcpServer(serverId);
  },
  createMcpServer(body: NewMcpServer) {
    return api!.createMcpServer(body);
  },
  updateMcpServer(serverId: string, body: McpServerPatch) {
    return api!.updateMcpServer(serverId, body);
  },
  checkMcpServerConnection(serverId: string) {
    return api!.checkMcpServerConnection(serverId);
  },
  probeMcpServer(url: string) {
    return api!.probeMcpServer(url);
  },
  startMcpSignIn(body: NewMcpSignIn) {
    return api!.startMcpSignIn(body);
  },
  listMcpAccounts(serverId: string) {
    return api!.listMcpAccounts(serverId);
  },
  startMcpAccountSignIn(serverId: string, body: NewMcpAccountSignIn) {
    return api!.startMcpAccountSignIn(serverId, body);
  },
  updateMcpAccount(serverId: string, accountId: string, body: McpAccountPatch) {
    return api!.updateMcpAccount(serverId, accountId, body);
  },
  deleteMcpAccount(serverId: string, accountId: string) {
    return api!.deleteMcpAccount(serverId, accountId);
  },
  setMcpAgentAccount(serverId: string, agentId: string, accountId: string | null) {
    return api!.setMcpAgentAccount(serverId, agentId, accountId);
  },
  setMcpServerIcon(serverId: string, icon: string | null) {
    return api!.setMcpServerIcon(serverId, icon);
  },
  deleteMcpServer(serverId: string) {
    return api!.deleteMcpServer(serverId);
  },
  listMcpServerTools(serverId: string) {
    return api!.listMcpServerTools(serverId);
  },
  reviewMcpTool(serverId: string, tool: string, risk: McpToolRisk) {
    return api!.reviewMcpTool(serverId, tool, risk);
  },
  listMcpRules(serverId: string): Promise<McpRule[]> {
    return api!.listMcpRules(serverId);
  },
  createMcpRule(serverId: string, body: NewMcpRule) {
    return api!.createMcpRule(serverId, body);
  },
  deleteMcpRule(serverId: string, ruleId: string) {
    return api!.deleteMcpRule(serverId, ruleId);
  },
  previewMcpAccess(serverId: string, body: McpAccessPreviewRequest) {
    return api!.previewMcpAccess(serverId, body);
  },
  /** One agent on every server: what it sees there, and what each tool would get now. */
  getAgentMcpAccess(agentId: string) {
    return api!.getAgentMcpAccess(agentId);
  },
  /** Agents by servers: how many tools each agent gets on each server (all of it, a project's, or the caller's). */
  getMcpAccessMap(scope?: McpAccessScope) {
    return api!.getMcpAccessMap(scope);
  },
  /** One page of the gateway's MCP tool calls (and their outcomes) matching `filter`, newest first, as the API lists them. */
  mcpCallEvents(filter: AuditFilter, cursor: string | null) {
    return api!.listAuditEvents({
      cursor,
      limit: 100,
      filter: {
        ...filter,
        kind: ["mcp.upstream_call", "mcp.upstream_outcome"],
      },
    });
  },
  /** The rules on any server that name a project, or the caller (as themself, a group of theirs or their agent). */
  listMcpRulesNaming(scope: McpAccessScope) {
    return api!.listMcpRulesNaming(scope);
  },
};
