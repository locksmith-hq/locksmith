// The sample workspace: its members, roles, groups and connections.
import type { Connection, Member, PolicyState, ProjectRole, Role, Share, Workspace } from "./types";
import { NOW } from "../time";
import { d, h, m } from "./units";

/** The workspace's policies: read from the API when connected; sample data shows the defaults. */
export const policies: { items: PolicyState[] } = {
  items: [
    { policy: "protect_production", enabled: true },
    { policy: "agent_identity_grants_expire", enabled: true },
  ],
};
export const workspaces: Workspace[] = [
  { name: "Tomer's workspace", sub: "Owner" },
  { name: "Acme", sub: "5 members · 2 teams" },
];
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
