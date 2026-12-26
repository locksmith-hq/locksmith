import type { Samples } from "../../lib/sample";
import type { Approval } from "./words";

const at = (hours: number) => new Date(Date.now() + hours * 3_600_000).toISOString();

const request = (a: Pick<Approval, "id" | "agent_name" | "kind" | "preview"> & Partial<Approval>): Approval => ({
  agent_id: "agt_1",
  requested_by: "usr_1",
  secret_name: "STRIPE_SECRET_KEY",
  state: "open",
  decision_note: "",
  can_approve: true,
  can_approve_once: true,
  can_approve_for_a_while: true,
  chosen_approvers: false,
  approvals_needed: 1,
  approvals_given: 0,
  created_at: at(-0.1),
  expires_at: at(23.9),
  ...a,
});

const items = [
  request({
    id: "apv_1",
    agent_name: "Claude Code",
    kind: "http",
    preview: {
      method: "POST",
      host: "api.stripe.com",
      path: "/v1/refunds",
      headers: [{ name: "content-type", text: "application/x-www-form-urlencoded" }],
      body: {
        text: "amount=4900\ncurrency=usd\nreason=requested_by_customer",
        bytes: 54,
        truncated: false,
        redacted: false,
      },
    },
  }),
  request({
    id: "apv_2",
    agent_name: "Codex",
    kind: "git_push",
    secret_name: "GITHUB_TOKEN",
    can_approve_for_a_while: false,
    preview: {
      method: "PUSH",
      host: "github.com",
      path: "/acme/web",
      action: {
        kind: "git_push",
        updates: [
          { ref: "refs/heads/old-checkout", change: "delete", old: "1a2b3c4d5e6f7081920a1b2c3d4e5f6071829304" },
          { ref: "refs/heads/main", change: "update" },
        ],
      },
    },
  }),
  request({
    id: "apv_3",
    agent_name: "Cursor",
    kind: "database",
    secret_name: "ORDERS_DB_URL",
    can_approve: false,
    can_approve_once: false,
    preview: {
      method: "CONNECT",
      host: "db.acme.example",
      path: "/orders",
      action: { kind: "database", database: "orders", role: "reporting" },
    },
  }),
];

export default {
  "GET /v1/agent-approvals": { items },
  "POST /v1/agent-approvals/apv_1/deny": items[0],
  "POST /v1/agent-approvals/apv_2/deny": items[1],
  "POST /v1/agent-approvals/apv_3/deny": items[2],
  "plugin:presence|approve": () => "approved",
} satisfies Samples;
