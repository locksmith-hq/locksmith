import type { components } from "@locksmith/sdk";

const at = (minutes: number) => new Date(Date.now() + minutes * 60_000).toISOString();

export default {
  "GET /v1/agent-approvals": {
    items: [
      {
        id: "apv_refund",
        agent_id: "agt_claude",
        agent_name: "Claude Code",
        kind: "http",
        state: "open",
        preview: {
          method: "POST",
          host: "api.stripe.com",
          path: "/v1/refunds",
          headers: [],
          headers_truncated: false,
        },
        secret_id: "sec_stripe",
        secret_name: "STRIPE_SECRET_KEY",
        created_at: at(-1),
        expires_at: at(23 * 60),
        can_approve: true,
        can_approve_once: true,
        can_approve_for_a_while: true,
        chosen_approvers: false,
        decision_note: "",
      } satisfies Partial<components["schemas"]["AgentApproval"]>,
    ],
  },
};
