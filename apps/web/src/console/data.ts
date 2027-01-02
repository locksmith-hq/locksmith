// Sample data for the console. Nothing here is read from a control plane.
import type { AgentProfile, Limits, WorkspaceHold } from "@locksmith/control-plane-client";
import type { IconName } from "./kit";
import { NOW } from "./time";

/** Set by live.ts when the console shows a real organization: per-project sample rows are then not made up. */
export const live = { on: false };
/** Whether every agent of the workspace is paused (T8): read from the API when connected; sample data starts unpaused. */
export const agentPause = { on: false };
/** The holds on the workspace (billing, an admin, a security quarantine, a quota): read from the API; none on sample data. */
export const holds: { items: WorkspaceHold[] } = { items: [] };

/** A built-in policy the workspace enforces (owner decisions GP-1 to GP-7). Every policy ships on. */
export interface PolicyState {
  policy: "protect_production" | "agent_identity_grants_expire";
  enabled: boolean;
}
/** The workspace's policies: read from the API when connected; sample data shows the defaults. */
export const policies: { items: PolicyState[] } = {
  items: [
    { policy: "protect_production", enabled: true },
    { policy: "agent_identity_grants_expire", enabled: true },
  ],
};

/** Production access on one project beyond its managers, as its Access > Production access tab lists it. */
export interface ProductionGrant {
  id: string;
  /** The member's email, or the group's id (groups are Team). */
  who: string;
  group: boolean;
  /** Unix seconds, or null until removed. */
  expires: number | null;
  reason: string;
}

/**
 * One key, or every secret of one environment, given to a person or a group (PK-1 to PK-7). It adds to their project
 * role, and every agent the person connected follows it.
 */
export interface PersonGrant {
  id: string;
  /** The member's email, or the group's id (groups are Team). */
  who: string;
  group: boolean;
  project: string;
  /** Null for every environment of the project, new ones included. */
  env: string | null;
  /** The one secret's id; null for every secret of the environment, new ones included. */
  secret: string | null;
  /** Also writes new versions; otherwise they see it and their agents use it. */
  canWrite: boolean;
  /** Unix seconds, or null until removed. */
  expires: number | null;
  given: number;
  /** Whether the viewer may renew or change it (they manage its project). */
  canManage: boolean;
}

const m = 60,
  h = 3600,
  d = 86400;

export interface Project {
  id: string;
  description: string;
  /** The project's environments, in the order they are shown. Its own: copied from `defaults` when it was made. */
  envs: string[];
  /** The environments tagged production (any number, usually one). */
  prod: string[];
  /** What agents may do without asking, by environment; one that limits nothing has no entry. */
  agentLimits?: Record<string, EnvironmentLimits>;
  /** The project's picture (an image data URL); without one its initials show. */
  avatar?: string;
  /** Sample data only: with an API, the Compare tab reads it. */
  comparison?: Comparison;
}

/** Which differences between a project's environments are on purpose. */
export interface Comparison {
  /** The environments that are not compared. */
  leftOut: string[];
  /** The secrets each environment does without, by name. */
  notNeeded: Record<string, string[]>;
}
export const comparisonOf = (p: Project): Comparison => p.comparison ?? { leftOut: [], notNeeded: {} };

/** What agents may do without asking with an environment's secrets. */
export interface EnvironmentLimits {
  limits: Limits;
  /** They hold for agent identities too, not only for users' agents. */
  agentIdentities: boolean;
}

/** Keeps a project's agent limits with an environment that is renamed (`to`), or drops them with one that is removed. */
export function moveLimits(p: Project, env: string, to?: string) {
  const { [env]: limits, ...others } = p.agentLimits ?? {};
  p.agentLimits = limits && to ? { ...others, [to]: limits } : others;
}

/** One environment of the workspace's starting list. */
export interface DefaultEnv {
  name: string;
  production: boolean;
}

/**
 * The environments a new project starts with (the workspace's default environments). A project copies the list when it
 * is made; changing the list later leaves existing projects as they are.
 */
export const defaults: { envs: DefaultEnv[] } = {
  envs: [
    { name: "development", production: false },
    { name: "staging", production: false },
    { name: "production", production: true },
  ],
};

/** True when `env` is tagged production in `project` (by id); false for an unknown project or environment. */
export function isProd(project: string, env: string): boolean {
  return projects.find((p) => p.id === project)?.prod.includes(env) ?? false;
}

function project(id: string, description: string, envs: DefaultEnv[] = defaults.envs): Project {
  return {
    id,
    description,
    envs: envs.map((e) => e.name),
    prod: envs.filter((e) => e.production).map((e) => e.name),
  };
}
export interface Grant {
  agent: string;
  expires: number | null;
  /** How the agent uses it: the gateway makes the call (`relay`) or vends short-lived credentials (`delegate`). */
  mode?: "relay" | "delegate";
  /** When it was given; unset on sample rows. */
  given?: number;
}
export interface Secret {
  id: string;
  project: string;
  env: string;
  name: string;
  version: number;
  updated: number;
  lastUsed: number | null;
  grants: Grant[];
  /** Only the workspace's owners and admins, the project's admins and those granted it reach it (PK-3). */
  restricted?: boolean;
  /** A decoy a paid build planted to catch whoever reaches for it: never counted as one of the workspace's secrets. */
  decoy?: boolean;
  /** A role of a cloud account the gateway signs in to with its own identity: it never has a value or a version. */
  cloudRole?: boolean;
  /** Its credential is made when it is used, so it never has a value or a version. */
  dynamic?: boolean;
}
/** The secrets that count as the workspace's own: decoys are left out of every count and health list. */
export const counted = <S extends { decoy?: boolean }>(ss: S[]) => ss.filter((s) => !s.decoy);
export interface Agent {
  name: string;
  description: string;
  icon: IconName;
  machine: string;
  enrolled: number;
  /** Its last call through the gateway; null before the first one. */
  lastSeen: number | null;
  /** What Locksmith knows about it (whose it is, its client, where it is used); unset on sample rows. */
  profile?: AgentProfile;
  /** Set while it is blocked on sample data; a connected agent's block is in its profile. */
  block?: { until: string | null } | null;
  /** Rules on what it may call through the gateway; unset or null when it has none. */
  limits?: Limits | null;
}
export interface Session {
  id: string;
  agent: string;
  project: string;
  env: string;
  secrets: string[];
  started: number;
  /** Its last call. */
  lastSeen: number;
  /** `blocked`: its agent is blocked for now, so it is refused until the block ends. */
  state: "active" | "revoked" | "ended" | "blocked";
  endedAt?: number;
  /** What a session reported by the gateway is for (`http`, `git`, `aws`, `pg`, `mcp`): its first use; unset on sample rows. */
  kind?: string;
  /** Every kind of use the session made, in the order first used; unset on sample rows. */
  kinds?: string[];
  /** The agent's own id of the conversation the session is; none when the agent does not say it. */
  conversation?: string | null;
  /** Calls the gateway counted, and the caller's last address and User-Agent (admins only); unset on sample rows. */
  calls?: number;
  ip?: string | null;
  userAgent?: string | null;
}

/** How long after its last call a session is live. */
export const LIVE_SECS = 15 * 60;

/** Not over: live, or held by a block that ends. Such a session can be revoked. */
export const isOpen = (s: Pick<Session, "state">): boolean => s.state === "active" || s.state === "blocked";
type Outcome = "ok" | "pending" | "denied" | "redaction_failed";
export interface Event {
  seq: number;
  at: number;
  /** The event's code (`relay.attempt`) from the control plane, or words on sample data. */
  label: string;
  /** A ledger reference (`secret:<id>`) from the control plane, or words on sample data. */
  target: string;
  actor: string;
  outcome: Outcome;
  digest: string;
  /** The upstream host a gateway event names, when it names one. */
  host?: string;
  /** Who approved the call the event belongs to (`user:<id>`). */
  approvedBy?: string;
  /** What it was about in words, for an event that no reference names: a file on a computer. */
  about?: string;
  /** The recording it is in, by public id. */
  recording?: string;
}

/** A project that has just been created: a copy of the workspace's default environments. */
export const newProject = (
  id: string,
  envs: (DefaultEnv & { limits?: EnvironmentLimits })[] = defaults.envs,
): Project => ({
  ...project(id, "", envs),
  agentLimits: Object.fromEntries(envs.flatMap((e) => (e.limits ? [[e.name, e.limits]] : []))),
});
const without = (gone: string) => defaults.envs.filter((e) => e.name !== gone);

export const projects: Project[] = [
  {
    ...project("acme-api", "Public REST API and background workers"),
    comparison: { leftOut: [], notNeeded: { development: ["GITHUB_DEPLOY_TOKEN"], staging: ["GITHUB_DEPLOY_TOKEN"] } },
  },
  project("acme-web", "Customer web app", without("staging")),
  project("billing", "Invoices, payouts and the Stripe integration", without("development")),
];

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

let n = 0;
const s = (
  project: string,
  env: string,
  name: string,
  version: number,
  updatedAgo: number,
  usedAgo: number | null,
  grants: Grant[],
): Secret => ({
  id: `sec_${++n}`,
  project,
  env,
  name,
  version,
  updated: NOW - updatedAgo,
  lastUsed: usedAgo === null ? null : NOW - usedAgo,
  grants,
});
const g = (agent: string, inSecs: number | null = null): Grant => ({
  agent,
  expires: inSecs === null ? null : NOW + inSecs,
});

export const secrets: Secret[] = [
  s("acme-api", "production", "STRIPE_SECRET_KEY", 4, 12 * d, 2 * m, [g("ci-deploy"), g("claude-laptop", 5 * h)]),
  s("acme-api", "production", "DATABASE_URL", 2, 48 * d, 3 * m, [g("ci-deploy")]),
  s("acme-api", "production", "OPENAI_API_KEY", 7, 3 * d, 40, [g("claude-laptop", 5 * h), g("review-bot", 6 * d)]),
  s("acme-api", "production", "SENTRY_AUTH_TOKEN", 1, 90 * d, 9 * d, []),
  s("acme-api", "production", "GITHUB_DEPLOY_TOKEN", 3, 20 * d, 3 * m, [g("ci-deploy")]),
  s("acme-api", "staging", "STRIPE_SECRET_KEY", 2, 30 * d, 2 * h, [g("claude-laptop")]),
  s("acme-api", "staging", "DATABASE_URL", 5, 6 * d, 50 * m, [g("claude-laptop"), g("ci-deploy")]),
  s("acme-api", "development", "OPENAI_API_KEY", 3, 15 * d, 12 * m, [g("claude-laptop")]),
  s("acme-api", "development", "DATABASE_URL", 1, 70 * d, 12 * m, [g("claude-laptop")]),
  s("acme-web", "production", "POSTHOG_API_KEY", 1, 110 * d, 1 * d, [g("ci-deploy")]),
  s("acme-web", "development", "MAPBOX_TOKEN", 2, 33 * d, null, []),
  s("billing", "production", "STRIPE_SECRET_KEY", 6, 1 * d, 6 * m, [g("codex-billing", 2 * h)]),
  s("billing", "production", "TAX_API_KEY", 2, 25 * d, 4 * d, [g("codex-billing", 2 * h)]),
  s("billing", "staging", "STRIPE_SECRET_KEY", 3, 14 * d, 6 * m, [g("codex-billing")]),
  // A credential saved as two secrets, as people do: a Basic auth binding combines them (SB-1).
  s("acme-api", "production", "JIRA_USER", 1, 40 * d, 2 * d, []),
  s("acme-api", "production", "JIRA_API_TOKEN", 1, 40 * d, 2 * d, []),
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

const hex = (i: number) => ((0x9e3779b1 * (i + 7)) >>> 0).toString(16).padStart(8, "0");
const e = (i: number, ago: number, label: string, target: string, actor: string, outcome: Outcome = "ok"): Event => ({
  seq: 18420 - i,
  at: NOW - ago,
  label,
  target,
  actor,
  outcome,
  digest: hex(i),
});

export const events: Event[] = [
  e(0, 40, "Secret used", "acme-api/production/OPENAI_API_KEY → api.openai.com", "claude-laptop"),
  e(1, 2 * m, "Secret used", "acme-api/production/STRIPE_SECRET_KEY → api.stripe.com", "claude-laptop"),
  e(2, 2 * m + 20, "Session started", "se_8f2a1c04Kd3xQm", "claude-laptop"),
  e(3, 3 * m, "Secret used", "acme-api/production/GITHUB_DEPLOY_TOKEN → api.github.com", "ci-deploy"),
  e(4, 4 * m, "Blocked", "acme-api/production/SENTRY_AUTH_TOKEN, no grant", "ci-deploy", "denied"),
  e(5, 6 * m, "Secret used", "billing/production/STRIPE_SECRET_KEY → api.stripe.com", "codex-billing"),
  e(
    6,
    9 * m,
    "Redaction failed",
    "billing/production/TAX_API_KEY, response withheld",
    "codex-billing",
    "redaction_failed",
  ),
  e(7, 31 * m, "Access granted", "acme-api/production/STRIPE_SECRET_KEY to claude-laptop, 6h", "tomer"),
  e(8, 44 * m, "Session revoked", "se_1b22f0c9Jt4uNe", "dana"),
  e(
    9,
    45 * m,
    "Blocked",
    "billing/staging/STRIPE_SECRET_KEY → pastebin.example, host not allowed",
    "codex-billing",
    "denied",
  ),
  e(10, 5 * h, "Secret used", "acme-api/production/OPENAI_API_KEY → api.openai.com", "review-bot"),
  e(11, 1 * d, "Version added", "billing/production/STRIPE_SECRET_KEY v6", "dana"),
  e(12, 2 * d, "Agent enrolled", "review-bot", "tomer"),
  e(13, 3 * d, "Version added", "acme-api/production/OPENAI_API_KEY v7", "tomer"),
];

// The hub: every product, grouped. A product without `href` is on the roadmap and not built yet.
export interface Product {
  id: string;
  name: string;
  icon: IconName;
  tint: "a" | "b" | "c" | "d";
  group: string;
  blurb: string;
  href?: string;
}
export const products: Product[] = [
  {
    id: "access",
    name: "Agent Gateway",
    icon: "relay",
    tint: "a",
    group: "Products",
    href: "#/access",
    blurb:
      "Give AI agents working access to APIs, Git, AWS and databases. Locksmith uses the credential for them, so no agent ever holds it.",
  },
  {
    id: "secrets",
    name: "Secret Management",
    icon: "key",
    tint: "d",
    group: "Products",
    href: "#/secrets",
    blurb: "Keep secrets per project and environment, with versions, rotation and sync to where your apps run.",
  },
  {
    id: "certs",
    name: "Certificates",
    icon: "certificate",
    tint: "b",
    group: "Products",
    blurb: "Run your own certificate authorities, and issue and revoke certificates for TLS and mTLS.",
  },
  {
    id: "keys",
    name: "KMS",
    icon: "lock",
    tint: "c",
    group: "Products",
    blurb:
      "Create and hold encryption and signing keys. Apps encrypt, decrypt, sign and verify without exporting a key.",
  },
  {
    id: "broker",
    name: "Access Broker",
    icon: "db",
    tint: "b",
    group: "Products",
    blurb: "Users and agents reach databases and servers through brokered, recorded sessions. No standing passwords.",
  },
  {
    id: "scan",
    name: "Security",
    icon: "shield",
    tint: "d",
    group: "Products",
    blurb: "Find keys that leaked into your repositories, and where each one is.",
  },
];
// Organization pages that are named in the sidebar but not built in the console yet.
export const extras: Product[] = [
  {
    id: "integrations",
    name: "Integrations",
    icon: "s_code",
    tint: "a",
    group: "",
    blurb: "Connect agents (Claude Code, Cursor, Codex), CI systems and cloud accounts.",
  },
  {
    id: "billing",
    name: "Usage and billing",
    icon: "clock",
    tint: "a",
    group: "",
    blurb: "Seats, agents and their requests this month. A billing problem never blocks unlock or export.",
  },
  {
    id: "settings",
    name: "Settings",
    icon: "s_window",
    tint: "a",
    group: "",
    blurb: "Name, region, sign-in methods and data export for this workspace.",
  },
];

/**
 * A workspace is the account (decision WA-1): it holds the plan, the members and the data. There is one kind (WA-2).
 * Its icon (the company logo, say) is an uploaded image.
 */
export interface Workspace {
  name: string;
  sub: string;
  /** An image as a data URL, once one is uploaded. */
  icon?: string;
  /** Where its data is stored (an AWS region code), as the control plane reports it; unset on sample data. */
  region?: string;
}
export const workspaces: Workspace[] = [
  { name: "Tomer's workspace", sub: "Owner" },
  { name: "Acme", sub: "5 members · 2 teams" },
];
export interface Member {
  name: string;
  email: string;
  role: string;
  /** The user's groups, comma-separated (on sample data, their one group). */
  team: string;
  /** The user's groups by name, as the API lists them on every plan; unset on sample rows, which use `team`. */
  groups?: string[];
  /** The projects they can open, by name; unset where every member opens every project, and on sample rows. */
  projects?: string[];
  /** The user id from the control plane; unset on sample rows and pending invites. */
  id?: string;
  /** When the person was last active; unset when nothing reports it (the control plane does not, nor does an invite). */
  seen?: number;
  /** When the person joined; set for members read from the control plane, which reports no last-active time. */
  joined?: number;
  /** An invite that has not been accepted yet. */
  invited?: boolean;
  /** Set while an owner or admin blocks every agent of this person; `until` null lasts until unblocked. */
  agentsBlock?: { until: string | null } | null;
  /** The user's picture (an image data URL); without one their initials show. */
  avatar?: string;
}
/**
 * The signed-in user's own account, for User settings: how they signed in (read from their token by the API, so it
 * cannot be changed here), and whether the name shown is one they chose. The sample viewer signed in with Google.
 */
export const account: {
  login: { kind: string; name: string };
  /** The issuer's address, shown beside the provider. */
  issuer?: string;
  /** The name the user chose on User settings; unset, the console shows the name from their sign-in. */
  displayName?: string;
  /** The user asks for a code by email at every sign-in. */
  askEverySignIn?: boolean;
  /** Every way the user can sign in (`GET /v1/me` `sign_in_methods`): one per provider seen with their verified email. */
  signInMethods?: { kind: string; name: string; email: string | null; current: boolean }[];
  /** Who is signed in, as the control plane names them (`GET /v1/me`); unset on sample data. */
  userId?: string;
  /**
   * Workspaces the user created and still owns, and the most they may create (`GET /v1/me`; `max` null when nothing
   * limits it). Workspaces they were invited to never count.
   */
  workspaces?: { created: number; max: number | null };
  email?: string;
} = {
  login: { kind: "google", name: "Google" },
  signInMethods: [
    { kind: "google", name: "Google", email: "sam@acme.example", current: true },
    { kind: "github", name: "GitHub", email: "sam@acme.example", current: false },
  ],
  // Sample data: both sample workspaces were created by the viewer, under the hosted service's limit of 3.
  workspaces: { created: 2, max: 3 },
};

/**
 * How people sign in to the open workspace (`GET /v1/orgs/current/sign-in-rules`). `canSend`: this Locksmith can send
 * email, so a code can be required.
 */
export const signInRules = {
  allow_password: true,
  allow_google: true,
  allow_github: true,
  require_email_code: false,
  canSend: true,
};

export const members: Member[] = [
  {
    name: "Tomer Levy",
    email: "tomer@acme.example",
    role: "Owner",
    team: "Platform",
    seen: NOW - 2 * m,
  },
  {
    name: "Dana Okafor",
    email: "dana@acme.example",
    role: "Admin",
    team: "Billing",
    seen: NOW - 44 * m,
  },
  {
    name: "Ravi Menon",
    email: "ravi@acme.example",
    role: "Member",
    team: "Platform",
    seen: NOW - 3 * h,
  },
  {
    name: "Lea Fischer",
    email: "lea@acme.example",
    role: "Member",
    team: "Billing",
    seen: NOW - 2 * d,
  },
  {
    name: "Sam Ito",
    email: "sam@acme.example",
    role: "Member",
    team: "Platform",
    seen: NOW - 6 * d,
  },
];
/** A member's name for their email, when the members list gives one. */
export const memberName = (email: string) => members.find((m) => m.email === email)?.name || email;

/** Sample users from the viewer's other workspaces, offered when inviting; the API's search replaces them when connected. */
export const inviteCandidates: { name: string | null; email: string }[] = [
  { name: "Mina Park", email: "mina@acme.example" },
  { name: "Omar Haddad", email: "omar@acme.example" },
  { name: "Jonas Berg", email: "jonas@northwind.example" },
  { name: null, email: "priya@northwind.example" },
];

/**
 * The signed-in person's row of `members`. Connected, it is found by the control plane's user id, then by email, and
 * is unset when neither matches (never someone else's row). Sample data, and an API that names no one (the dev org
 * header), have the viewer first.
 */
export function viewer(): Member | undefined {
  if (!account.userId && !account.email) return members[0];
  return (
    (account.userId ? members.find((m) => m.id === account.userId) : undefined) ??
    (account.email ? members.find((m) => m.email === account.email) : undefined)
  );
}

const keyOf = (project: string, env: string, name: string) =>
  secrets.find((x) => x.project === project && x.env === env && x.name === name)?.id ?? null;

/**
 * Every secret of one environment, or of a whole project (`env` null), given to an agent. Secrets (and environments)
 * added later are included; restricted secrets only when the giver managed the project.
 */
export interface AgentScopeGrant {
  id: string;
  /** The agent's name. */
  agent: string;
  project: string;
  env: string | null;
  /** Unix seconds, or null until removed. */
  expires: number | null;
  given: number;
  includesRestricted: boolean;
}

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

// Each product is its own space: these are the sidebar items you get inside it. First item is the landing page.
export const spaces: Record<string, [tab: string, label: string, icon: IconName, group?: string][]> = {
  access: [
    ["sessions", "Sessions", "clock"],
    ["agents", "Agents", "sessions"],
    ["platforms", "Agent platforms", "run"],
    // Calls an agent's limits hold for a person's yes (agent data model v2, V6).
    ["approvals", "Approvals", "token"],
    ["grants", "Grants", "key"],
    ["bindings", "Bindings", "relay"],
    ["mcp-servers", "MCP servers", "s_terminal"],
    // Owners and admins only (navModel): every agent on every server.
    ["mcp-access", "Access map", "grid"],
    ["mcp-mine", "My access", "key"],
    ["mcp-activity", "Tool calls", "doc"],
    // Listed only in a build that has the requests inbox (navModel's `mcpRequests`).
    ["mcp-requests", "Requests", "token"],
    ["activity", "Activity", "doc"],
    ["settings", "Policies", "s_window"],
  ],
  secrets: [
    ["secrets", "Secrets", "key", "Secrets"],
    ["dynamic", "Dynamic secrets", "power", "Secrets"],
    ["compare", "Compare", "s_layers", "Secrets"],
    ["history", "History", "clock", "Secrets"],
    ["sharing", "Secret sharing", "arrow", "Secrets"],
    ["rotation", "Rotation", "rotate", "Lifecycle"],
    ["syncs", "Syncs", "relay", "Lifecycle"],
    ["access", "Agent access", "s_terminal", "Access"],
    ["mcp", "MCP tools", "token", "Access"],
    ["members", "Members", "sessions", "Access"],
    ["production", "Production access", "lock", "Access"],
    ["machines", "Machine identities", "run", "Access"],
    ["approvals", "Approvals", "token", "Access"],
    ["activity", "Activity", "doc", "Observe"],
    ["environments", "Environments", "s_layers", "Project"],
    ["settings", "Settings", "s_window", "Project"],
  ],
  // Secret Management with "All projects" in scope: only the pages that make sense across projects. Everything else
  // (rotation, syncs, members, environments, settings...) belongs to one project and appears once one is picked.
  "secrets-lobby": [
    ["secrets", "Secrets", "key"],
    ["activity", "Activity", "doc"],
    ["overview", "Overview", "grid"],
    ["sharing", "Secret sharing", "arrow"],
  ],
  certs: [
    ["overview", "Overview", "grid"],
    ["certificates", "Certificates", "certificate"],
    ["authorities", "Authorities", "shield"],
    ["alerts", "Expiry alerts", "s_window"],
    ["outside-roots", "Outside roots", "arrow"],
  ],
  keys: [
    ["keys", "Keys", "lock"],
    ["clients", "Clients", "s_terminal"],
    ["activity", "Activity", "doc"],
    ["settings", "Settings", "s_window"],
  ],
  broker: [
    ["resources", "Resources", "db"],
    ["accounts", "Accounts", "sessions"],
    ["sessions", "Sessions", "clock"],
    ["recordings", "Recordings", "s_window"],
    ["settings", "Settings", "s_window"],
  ],
  scan: [
    ["overview", "Overview", "grid", "Watch"],
    ["decoys", "Decoys", "key", "Watch"],
    ["detections", "Detections", "alert", "Watch"],
    ["webhooks", "Webhooks", "relay", "Watch"],
    ["findings", "Findings", "alert", "Scanning"],
    ["sources", "Sources", "git", "Scanning"],
    ["rules", "Rules", "shield", "Scanning"],
  ],
};

// Links that hand one secret to someone outside the workspace: a pasted value, or a saved secret's current version.
export interface Share {
  id: string;
  label: string;
  by: string;
  created: number;
  /** Null: no expiration. */
  expires: number | null;
  views: number;
  /** Null: no view limit. */
  maxViews: number | null;
  /** Worked out from the times and views when left out (sample rows). */
  state?: "active" | "expired" | "used" | "revoked" | "preparing" | "failed";
  /** The project it belongs to: a saved secret's, or the project whose page a value was pasted on. */
  project?: string;
  /** A saved secret, when one was shared. */
  secret?: { project: string; env: string; name: string };
  version?: number;
}
export const shares: Share[] = [
  {
    id: "shr_4k2",
    label: "Staging DB password for the contractor",
    by: "Tomer Levy",
    project: "acme-api",
    created: NOW - 3 * h,
    expires: NOW + 21 * h,
    views: 0,
    maxViews: 1,
  },
  {
    id: "shr_9aa",
    label: "Stripe test key for the design agency",
    by: "Dana Okafor",
    project: "billing",
    secret: { project: "billing", env: "staging", name: "STRIPE_SECRET_KEY" },
    version: 3,
    created: NOW - 2 * d,
    expires: NOW + 5 * d,
    views: 2,
    maxViews: 5,
  },
  {
    id: "shr_1zc",
    label: "Wi-Fi for the offsite",
    by: "Ravi Menon",
    created: NOW - 6 * d,
    expires: NOW + 1 * d,
    views: 1,
    maxViews: 1,
  },
];

// Who can open which project. Org owners and admins reach every project; a member only the ones listed here.
export type ProjectRole = "Admin" | "Developer" | "Viewer";
/** A project one user can open: their role on it (null when only keys or environments were given to them). */
export interface UserProject {
  name: string;
  role: string | null;
  granted: boolean;
}
export const projectMembers: Record<string, Record<string, ProjectRole>> = {
  "acme-api": { "ravi@acme.example": "Admin", "sam@acme.example": "Developer" },
  "acme-web": { "sam@acme.example": "Developer", "lea@acme.example": "Viewer" },
  billing: { "lea@acme.example": "Developer" },
};

// Organization roles and what each may do. Built-in roles are fixed; custom ones can be edited.
export const permissions: [area: string, key: string, label: string][] = [
  ["Organization", "org.users", "Invite, remove and change users"],
  ["Organization", "org.billing", "See usage and manage billing"],
  ["Organization", "org.settings", "Change organization settings"],
  ["Organization", "diagnostics.export", "Search and export the server's logs"],
  ["Secret Management", "sm.projects", "Create and delete projects"],
  ["Secret Management", "sm.all", "Open every project without being added"],
  ["Secret Management", "sm.share", "Share a secret through a link"],
  ["Agent Gateway", "gw.agents", "Enroll and remove agents"],
  ["Agent Gateway", "gw.revoke", "Revoke sessions"],
  ["Agent Gateway", "gw.pause", "Pause all agents"],
  ["Approvals", "ap.approve", "Approve access requests"],
];
/**
 * A self-hosted install has no bill and calls its one shared workspace a workspace: the Roles table drops billing and
 * says "Workspace". Called once its settings are read, before any page shows the table.
 */
export function selfHostedPermissions() {
  const billing = permissions.findIndex(([, key]) => key === "org.billing");
  if (billing >= 0) permissions.splice(billing, 1);
  for (const p of permissions) {
    if (p[0] !== "Organization") continue;
    p[0] = "Workspace";
    p[2] = p[2].replace("organization", "workspace");
  }
}
export interface Role {
  name: string;
  builtIn: boolean;
  can: string[];
}
const ALL = permissions.map(([, k]) => k);
export const roles: Role[] = [
  { name: "Owner", builtIn: true, can: ALL },
  { name: "Admin", builtIn: true, can: ALL },
  { name: "Member", builtIn: true, can: ["sm.projects", "sm.share", "gw.revoke"] },
];
export const groups = [
  {
    name: "Platform",
    projects: "acme-api, acme-web",
    about: "Runs the API and the web app",
  },
  { name: "Billing", projects: "billing", about: "Owns invoices and payouts" },
];

// Integrations: one shared set of connections to outside systems. Products pick from these; they never configure their own.
export const kinds = ["Agents", "Source and CI", "Cloud", "Databases", "Identity", "Notifications"] as const;
export type Kind = (typeof kinds)[number];
export interface Connection {
  id: string;
  kind: Kind;
  provider: string;
  name: string;
  icon: IconName;
  uses: [product: string, what: string][];
  scope: string;
  problem?: string;
  /**
   * Whether it works, from its last check (design CV-2): active; needs a new sign-in (a revoked or expired token, an
   * uninstalled app); failing for another reason (the reason is in `problem`); or paused by a user. Unset: not checked.
   */
  status?: ConnectionStatus;
  /** When the status last changed, in seconds since the epoch. */
  since?: number;
}
export type ConnectionStatus = "active" | "reconnect" | "failing" | "paused";
export const connections: Connection[] = [
  {
    id: "c1",
    status: "active",
    kind: "Agents",
    provider: "Claude Code",
    name: "Claude Code plugin",
    icon: "s_claude",
    uses: [["Agent Gateway", "2 agents"]],
    scope: "All projects",
  },
  {
    id: "c2",
    status: "active",
    kind: "Agents",
    provider: "Codex",
    name: "Codex plugin",
    icon: "s_code",
    uses: [["Agent Gateway", "1 agent"]],
    scope: "All projects",
  },
  {
    id: "c3",
    status: "active",
    kind: "Source and CI",
    provider: "GitHub",
    name: "acme (GitHub organization)",
    icon: "git",
    uses: [
      ["Agent Gateway", "2 targets"],
      ["Secret Management", "3 syncs"],
      ["Security", "4 sources"],
    ],
    scope: "All projects",
  },
  {
    id: "c4",
    status: "active",
    kind: "Cloud",
    provider: "AWS",
    name: "Production account",
    icon: "aws",
    uses: [
      ["Agent Gateway", "1 target"],
      ["Secret Management", "1 rotation"],
      ["KMS", "root key"],
    ],
    scope: "acme-api, billing",
  },
  {
    id: "c5",
    kind: "Cloud",
    provider: "Vercel",
    name: "acme-web on Vercel",
    icon: "http",
    uses: [["Secret Management", "2 syncs"]],
    scope: "acme-web",
    status: "reconnect",
    problem: "Vercel revoked the token. Its 2 syncs are paused until you sign in again.",
  },
  {
    id: "c6",
    status: "active",
    kind: "Databases",
    provider: "Postgres",
    name: "billing-db",
    icon: "db",
    uses: [
      ["Secret Management", "1 dynamic secret"],
      ["Access Broker", "1 resource"],
    ],
    scope: "billing",
  },
  {
    id: "c7",
    status: "active",
    kind: "Identity",
    provider: "Okta",
    name: "Okta sign-in and provisioning",
    icon: "shield",
    uses: [["Organization", "sign-in for 5 users"]],
    scope: "Organization",
    problem: "Provisioning token expires in 3 days",
  },
  {
    id: "c8",
    status: "failing",
    problem: "Slack answers channel_not_found: the channel was renamed or archived.",
    kind: "Notifications",
    provider: "Slack",
    name: "#security channel",
    icon: "alert",
    uses: [["Organization", "blocked requests, expiring grants"]],
    scope: "Organization",
  },
];

/**
 * A project's new name everywhere the console keeps it by name: the project, its secrets, sessions, given keys,
 * shared links and who can open it. Objects change in place, so pages holding them see the new name.
 */
export function renameProject(from: string, to: string) {
  const p = projects.find((x) => x.id === from);
  if (p) p.id = to;
  for (const list of [secrets, sessions, personGrants, shares] as {
    project?: string;
  }[][])
    for (const x of list) if (x.project === from) x.project = to;
  for (const x of shares) if (x.secret?.project === from) x.secret.project = to;
  if (projectMembers[from]) {
    projectMembers[to] = projectMembers[from]!;
    delete projectMembers[from];
  }
}
