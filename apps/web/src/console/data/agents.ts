// Sample agents, their sessions and grants.
import type { Agent, AgentScopeGrant, PersonGrant, Session } from "./types";
import { secrets } from "./projects";
import type { AgentProfile } from "@locksmith/control-plane-client";
import { NOW } from "../time";
import { d, h, m } from "./units";

/** How long after its last call a session is live. */
export const LIVE_SECS = 15 * 60;

/** Not over: live, or held by a block that ends. Such a session can be revoked. */
export const isOpen = (s: Pick<Session, "state">): boolean => s.state === "active" || s.state === "blocked";

/** A sample agent's profile (made-up names, addresses from the documentation ranges). */
const profile = (
  agentName: string,
  over: Partial<AgentProfile> & Pick<AgentProfile, "type" | "credential">,
  seenAgo: number,
): AgentProfile => ({
  agent_id: `sample-${agentName}`,
  agent_name: agentName,
  person: null,
  product: null,
  logo: null,
  mcp: null,
  registration: null,
  block: null,
  connected: null,
  usage: {
    first_seen_at: new Date((NOW - 20 * 86400) * 1000).toISOString(),
    last_seen_at: new Date((NOW - seenAgo) * 1000).toISOString(),
    calls: 0,
    last_ip: null,
    last_user_agent: null,
  },
  ...over,
});
const sampleMcp = (name: string, version: string, ip: string, ua: string) => ({
  name,
  title: null,
  version,
  website: null,
  protocol_version: "2025-06-18",
  capabilities: ["elicitation", "roots"],
  at: new Date((NOW - 3600) * 1000).toISOString(),
  user_agent: ua,
  ip,
});

export const agents: Agent[] = [
  {
    name: "claude-laptop",
    description: "Claude Code on Tomer's MacBook",
    icon: "s_claude",
    machine: "Claude Code 2.1.3",
    enrolled: NOW - 21 * d,
    lastSeen: NOW - 40,
    profile: profile(
      "claude-laptop",
      {
        type: "person",
        credential: "oauth",
        person: { user_id: "sample-tomer", email: "tomer@acme.example" },
        product: "Claude Code",
        logo: "claude",
        mcp: sampleMcp("claude-code", "2.1.3", "203.0.113.24", "claude-code/2.1.3 (cli)"),
        registration: {
          name: "Claude Code",
          uri: null,
          software_id: null,
          software_version: null,
          returns_to: "this computer",
        },
        connected: {
          at: new Date((NOW - 21 * 86400) * 1000).toISOString(),
          timezone: "Asia/Jerusalem",
          location: "Tel Aviv, IL",
          user_agent: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Chrome/142.0",
          ip: "203.0.113.24",
        },
      },
      40,
    ),
  },
  {
    name: "ci-deploy",
    description: "GitHub Actions deploy job",
    icon: "s_terminal",
    machine: "gha-runner",
    enrolled: NOW - 64 * d,
    lastSeen: NOW - 3 * m,
    profile: profile("ci-deploy", { type: "agent_identity", credential: "workload_identity" }, 3 * m),
  },
  {
    name: "codex-billing",
    description: "Codex working on the billing service",
    icon: "s_code",
    machine: "OpenAI Codex 0.63.0",
    enrolled: NOW - 9 * d,
    lastSeen: NOW - 6 * m,
    profile: profile(
      "codex-billing",
      {
        type: "person",
        credential: "oauth",
        person: { user_id: "sample-dana", email: "dana@acme.example" },
        product: "OpenAI Codex",
        logo: "openai",
        mcp: sampleMcp("codex-mcp-client", "0.63.0", "198.51.100.7", "codex_cli_rs/0.63.0 (Ubuntu 24.04; x86_64)"),
      },
      6 * m,
    ),
  },
  {
    name: "review-bot",
    description: "Pull request reviewer",
    icon: "s_spark",
    machine: "review-vm-2",
    enrolled: NOW - 2 * d,
    lastSeen: NOW - 5 * h,
    profile: profile("review-bot", { type: "agent_identity", credential: "enrollment_secret" }, 5 * h),
  },
];

export const sessions: Session[] = [
  {
    id: "se_8f2a1c04Kd3xQm",
    agent: "claude-laptop",
    project: "acme-api",
    env: "production",
    secrets: ["OPENAI_API_KEY", "STRIPE_SECRET_KEY"],
    started: NOW - 2 * m,
    conversation: "0d6f2a4e-91c7-4b1e-8a35-5f2c7be0a914",
    state: "active",
    kind: "mcp",
    calls: 214,
    ip: "203.0.113.24",
    userAgent: "claude-code/2.1.3 (cli)",
    lastSeen: NOW - 40,
  },
  {
    id: "se_51d9e7b2Rw7nTz",
    agent: "ci-deploy",
    project: "acme-api",
    env: "production",
    secrets: ["GITHUB_DEPLOY_TOKEN", "DATABASE_URL"],
    started: NOW - 6 * m,
    state: "active",
    kind: "git",
    calls: 12,
    ip: "192.0.2.80",
    userAgent: "git/2.47.1",
    lastSeen: NOW - 3 * m,
  },
  {
    id: "se_c03e44a1Vb9hLp",
    agent: "codex-billing",
    project: "billing",
    env: "production",
    secrets: ["STRIPE_SECRET_KEY"],
    started: NOW - 13 * m,
    conversation: "019a7c31-5be2-7d40-9f16-3c8ad2e47b05",
    state: "active",
    kind: "http",
    calls: 58,
    ip: "198.51.100.7",
    userAgent: "codex_cli_rs/0.63.0 (Ubuntu 24.04; x86_64)",
    lastSeen: NOW - 6 * m,
  },
  {
    id: "se_77ab9d10Yc5sGf",
    agent: "review-bot",
    project: "acme-api",
    env: "production",
    secrets: ["OPENAI_API_KEY"],
    started: NOW - 5 * h - 40 * m,
    lastSeen: NOW - 5 * h - 15 * m,
    state: "ended",
    endedAt: NOW - 5 * h,
  },
  {
    id: "se_1b22f0c9Jt4uNe",
    agent: "codex-billing",
    project: "billing",
    env: "staging",
    secrets: ["STRIPE_SECRET_KEY"],
    started: NOW - 50 * m,
    lastSeen: NOW - 45 * m,
    state: "revoked",
    endedAt: NOW - 44 * m,
  },
];

const keyOf = (project: string, env: string, name: string) =>
  secrets.find((x) => x.project === project && x.env === env && x.name === name)?.id ?? null;

/** Whole environments and projects given to agents. Sample rows; the API's list replaces them when connected. */
export const agentScopeGrants: AgentScopeGrant[] = [];

/** Keys and environments given to people (PK-1). Sample rows; the API's list replaces them when connected. */
export const personGrants: PersonGrant[] = [
  {
    id: "pg-1",
    who: "lea@acme.example",
    group: false,
    project: "acme-api",
    env: "production",
    secret: keyOf("acme-api", "production", "STRIPE_SECRET_KEY"),
    canWrite: false,
    expires: NOW + 30 * d,
    given: NOW - 2 * d,
    canManage: true,
  },
  {
    id: "pg-2",
    who: "sam@acme.example",
    group: false,
    project: "billing",
    env: "staging",
    secret: null,
    canWrite: true,
    expires: null,
    given: NOW - 9 * d,
    canManage: true,
  },
];
