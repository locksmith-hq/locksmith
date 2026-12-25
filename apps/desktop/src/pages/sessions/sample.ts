import type { components } from "@locksmith/sdk";

type S = components["schemas"];

const ago = (minutes: number) => new Date(Date.now() - minutes * 60_000).toISOString();

const session = (id: string, agent: string, name: string, state: S["SessionState"], seen: number, calls: number) =>
  ({
    id,
    agent_id: agent,
    agent_name: name,
    state,
    blocked: false,
    calls,
    credential_kind: "oauth",
    started_at: ago(seen + 40),
    last_seen_at: ago(seen),
    expires_at: ago(-10),
    ended_at: state === "live" ? null : ago(seen),
    ip: null,
    user_agent: null,
    used: [],
  }) satisfies S["AgentSession"];

let seq = 9;
const event = (kind: string, minutes: number, outcome: string, attrs: Record<string, unknown>, secret?: string) => ({
  id: `evt_${seq}`,
  seq: seq--,
  at: ago(minutes),
  kind,
  category: "gateway",
  actor: "agent:agt_claude",
  outcome,
  attrs,
  prev_digest: "",
  digest: "",
  ...(secret && { target: `secret:${secret}` }),
});

export default {
  "GET /v1/me": { user_id: "usr_dana", email: "dana@acme.example", display_name: "Dana Reyes", live_updates: null },
  "GET /v1/agents": {
    items: [
      { id: "agt_claude", name: "Claude Code", owner_user_id: "usr_dana" },
      { id: "agt_codex", name: "Codex", owner_user_id: "usr_dana" },
    ],
  },
  "GET /v1/agent-sessions": {
    items: [
      session("se_1", "agt_claude", "Claude Code", "live", 1, 5),
      session("se_2", "agt_codex", "Codex", "live", 6, 2),
      session("se_3", "agt_claude", "Claude Code", "expired", 190, 31),
    ],
  },
  "GET /v1/secrets": {
    items: [
      { id: "sec_1", name: "STRIPE_SECRET_KEY" },
      { id: "sec_2", name: "GITHUB_TOKEN" },
    ],
  },
  "GET /v1/audit/events": {
    items: [
      event(
        "relay.denied",
        1,
        "denied",
        { method: "POST", host: "api.stripe.com", reason: "approval_required" },
        "sec_1",
      ),
      event("relay.outcome", 3, "ok", { method: "GET", host: "api.stripe.com", status: 200 }, "sec_1"),
      event("git.push", 8, "ok", { host: "github.com" }, "sec_2"),
      event("git.fetch", 12, "ok", { host: "github.com" }, "sec_2"),
      event("aws.credentials.denied", 20, "denied", { region: "eu-west-1", reason: "no_grant" }),
    ],
  },
};
