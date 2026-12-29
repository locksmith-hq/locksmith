// Requests for access on sample data (made-up names), so the Approvals page and its forms can be seen without an API.
import type { AccessRequest } from "@locksmith/control-plane-client";

const at = (hours: number) => new Date(Date.now() + hours * 3_600_000).toISOString();

const request = (over: Partial<AccessRequest> & Pick<AccessRequest, "id">): AccessRequest => ({
  state: "open",
  project_id: "prj_sample",
  project_name: "acme-api",
  environment_id: "env_sample",
  environment_name: "production",
  production: true,
  items: [{ id: "sec_sample", name: "DATABASE_URL" }],
  can_change: false,
  minutes: 60,
  reason: "Check the failed orders of last night",
  user_id: "usr_dana",
  user_name: "Dana Cohen",
  agent_id: null,
  agent_name: null,
  extends_id: null,
  created_at: at(-0.2),
  closes_at: at(160),
  decided_by: null,
  decided_by_name: null,
  decided_at: null,
  basis: null,
  note: "",
  ends_at: null,
  ended_at: null,
  longest_minutes: 60,
  can_approve: false,
  can_deny: false,
  can_send: false,
  can_withdraw: false,
  can_extend: false,
  can_end: false,
  ...over,
});

const ROWS: { mine: boolean; r: AccessRequest }[] = [
  {
    mine: false,
    r: request({ id: "acr_sample_1", can_approve: true, can_deny: true }),
  },
  {
    mine: true,
    r: request({
      id: "acr_sample_2",
      state: "draft",
      agent_id: "agt_sample",
      agent_name: "claude-laptop",
      user_id: "usr_you",
      user_name: "You",
      items: [
        { id: "sec_sample_2", name: "STRIPE_SECRET_KEY" },
        { id: "sec_sample_3", name: "STRIPE_WEBHOOK_SECRET" },
      ],
      reason: "Refund the two double charges you asked about",
      created_at: at(-0.5),
      closes_at: at(23),
      can_send: true,
      can_deny: true,
      can_withdraw: true,
    }),
  },
  {
    mine: true,
    r: request({
      id: "acr_sample_3",
      state: "active",
      project_name: "acme-web",
      environment_name: "development",
      production: false,
      items: [],
      can_change: true,
      minutes: 1440,
      longest_minutes: 1440,
      user_id: "usr_you",
      user_name: "You",
      reason: "Set up the new checkout",
      created_at: at(-20),
      closes_at: at(148),
      decided_by: "usr_dana",
      decided_by_name: "Dana Cohen",
      decided_at: at(-19),
      basis: "project_admin",
      ends_at: at(5),
      can_extend: true,
      can_end: true,
    }),
  },
];

export const sampleRequests = (whose?: "me" | "approval"): AccessRequest[] =>
  ROWS.filter(({ mine, r }) => (whose === "me" ? mine : whose === "approval" ? r.can_approve : true)).map(({ r }) => r);
