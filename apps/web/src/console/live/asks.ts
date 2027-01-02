// What waits for a yes: agents' calls and requests for access.
import type { AccessRequest, AgentApproval, McpServer } from "@locksmith/control-plane-client";
import { api } from "./ids";

/** Agents' calls that wait, or waited, for a person's yes, newest first; none on sample data. */
export const agentApprovals = async (state?: AgentApproval["state"]): Promise<AgentApproval[]> =>
  api ? api.listAgentApprovals(state ? { state } : {}) : [];

/** The MCP servers of the workspace, by name: what someone may ask access to. */
export async function serversToAsk(): Promise<McpServer[]> {
  const servers = api ? await api.listMcpServers() : (await import("../pages/mcp-servers-data")).sampleState().servers;
  return [...servers].sort((a, b) => a.display_name.localeCompare(b.display_name));
}

/** How many answered requests for access the list goes back. */
const ANSWERED_SHOWN = 200;
/** Requests for access, newest first: every one that waits, and the latest of the rest. */
export async function accessRequests(whose?: "me" | "approval"): Promise<AccessRequest[]> {
  if (!api) return (await import("../sampleRequests")).sampleRequests(whose);
  const only = whose ? { for: whose } : {};
  const [waiting, rest] = await Promise.all([
    api.listAccessRequests({ ...only, waiting: true }),
    whose === "approval"
      ? []
      : api.listAccessRequests({
          ...only,
          waiting: false,
          max: ANSWERED_SHOWN,
        }),
  ]);
  return [...waiting, ...rest].sort((a, b) => b.created_at.localeCompare(a.created_at));
}
