// Calls that wait for a user's yes, and requests for access.
import type { AccessAnswer, AccessRequest, AgentApproval, NewAccessRequest } from "../types";
import type { Http } from "../http";

export interface ApprovalCalls {
  /** Agents' calls that wait, or waited, for a person's yes, newest first, every page (at most `max`). */
  listAgentApprovals(filter?: { state?: AgentApproval["state"]; max?: number }): Promise<AgentApproval[]>;
  /** Lets a held call through: once (`call`), or calls to its method, host and path for `minutes` (`rule`). */
  approveAgentApproval(
    approvalId: string,
    choice: { scope: "call" } | { scope: "rule"; minutes: number },
    note?: string,
  ): Promise<AgentApproval>;
  /** Refuses a held call. */
  denyAgentApproval(approvalId: string, note?: string): Promise<AgentApproval>;
  /**
   * Requests for access the caller may see, newest first, every page (at most `max`): their own and their agents'
   * (`me`), those that wait for their answer (`approval`), or both and the rest they may see.
   */
  listAccessRequests(filter?: {
    for?: "me" | "approval";
    /** Only those that wait for an answer, or only those that do not any more. */
    waiting?: boolean;
    max?: number;
  }): Promise<AccessRequest[]>;
  getAccessRequest(requestId: string): Promise<AccessRequest>;
  /** Asks for access for the caller. Asking again for what already waits answers the same request. */
  askForAccess(request: NewAccessRequest): Promise<AccessRequest>;
  /** Sends an agent's request on, for its user, to those who may answer it. */
  sendAccessRequest(requestId: string): Promise<AccessRequest>;
  /** Approves a request, for the time asked for or less, or denies it. */
  answerAccessRequest(requestId: string, answer: AccessAnswer): Promise<AccessRequest>;
  /** Takes a request back before it is answered. */
  withdrawAccessRequest(requestId: string): Promise<AccessRequest>;
  /** Asks for more time for access that a request gave: a new request, which somebody answers. */
  askForMoreTime(requestId: string, more: { minutes: number; reason: string }): Promise<AccessRequest>;
  /** Ends the access a request gave now. */
  endRequestedAccess(requestId: string): Promise<AccessRequest>;
}

export const approvalCalls = ({ c, run }: Http): ApprovalCalls => ({
  listAgentApprovals: async (filter = {}) => {
    const out: AgentApproval[] = [];
    const max = filter.max ?? 500;
    let cursor: string | undefined;
    do {
      const page = await run(
        c.GET("/v1/agent-approvals", {
          params: {
            query: {
              ...(filter.state ? { state: filter.state } : {}),
              limit: 100,
              cursor,
            },
          },
        }),
      );
      out.push(...page.items);
      cursor = page.next ?? undefined;
    } while (cursor && out.length < max);
    return out.slice(0, max);
  },
  approveAgentApproval: (approval_id, choice, note) =>
    run(
      c.POST("/v1/agent-approvals/{approval_id}/approve", {
        params: { path: { approval_id } },
        body: { ...choice, ...(note ? { note } : {}) },
      }),
    ),
  denyAgentApproval: (approval_id, note) =>
    run(
      c.POST("/v1/agent-approvals/{approval_id}/deny", {
        params: { path: { approval_id } },
        body: note ? { note } : {},
      }),
    ),
  listAccessRequests: async ({ max = 500, ...filter } = {}) => {
    const out: AccessRequest[] = [];
    let cursor: string | undefined;
    do {
      const page = await run(
        c.GET("/v1/access-requests", {
          params: { query: { ...filter, limit: Math.min(max, 100), cursor } },
        }),
      );
      out.push(...page.items);
      cursor = page.next ?? undefined;
    } while (cursor && out.length < max);
    return out.slice(0, max);
  },
  getAccessRequest: (request_id) =>
    run(
      c.GET("/v1/access-requests/{request_id}", {
        params: { path: { request_id } },
      }),
    ),
  askForAccess: (body) => run(c.POST("/v1/access-requests", { body })),
  sendAccessRequest: (request_id) =>
    run(
      c.POST("/v1/access-requests/{request_id}/send", {
        params: { path: { request_id } },
      }),
    ),
  answerAccessRequest: (request_id, body) =>
    run(
      c.POST("/v1/access-requests/{request_id}/decision", {
        params: { path: { request_id } },
        body,
      }),
    ),
  withdrawAccessRequest: (request_id) =>
    run(
      c.POST("/v1/access-requests/{request_id}/withdraw", {
        params: { path: { request_id } },
      }),
    ),
  askForMoreTime: (request_id, body) =>
    run(
      c.POST("/v1/access-requests/{request_id}/extend", {
        params: { path: { request_id } },
        body,
      }),
    ),
  endRequestedAccess: (request_id) =>
    run(
      c.POST("/v1/access-requests/{request_id}/end", {
        params: { path: { request_id } },
      }),
    ),
});
