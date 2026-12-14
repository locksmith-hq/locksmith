// Fixture data for the MCP tool switches and clients, shaped like the control-plane responses.
// Test and story data only: ids and names, never a real token or a secret value.
import type { BindingSummary, Invite, InviteCreated, McpClient, McpToolSetting, Member, Problem } from "./index";

/** `GET /v1/orgs/current/members`: one member of each role. */
export const members: Member[] = [
  {
    user_id: "u1",
    email: "owner@acme.test",
    role: "owner",
    created_at: "2026-11-01T09:00:00.000Z",
    agents_blocked: false,
    agents_blocked_until: null,
    display_name: null,
    avatar: null,
    groups: [],
  },
  {
    user_id: "u2",
    email: "admin@acme.test",
    role: "admin",
    created_at: "2026-11-02T09:00:00.000Z",
    agents_blocked: false,
    agents_blocked_until: null,
    display_name: null,
    avatar: null,
    groups: [],
  },
  {
    user_id: "u3",
    email: "member@acme.test",
    role: "member",
    created_at: "2026-11-03T09:00:00.000Z",
    agents_blocked: false,
    agents_blocked_until: null,
    display_name: null,
    avatar: null,
    groups: [],
  },
];

/** A pending invite, as listed: no token. */
export const pendingInvite: Invite = {
  id: "i1",
  email: "new@acme.test",
  role: "member",
  invited_by: "u1",
  created_at: "2026-11-20T09:00:00.000Z",
  expires_at: "2026-11-27T09:00:00.000Z",
  accepted_at: null,
  revoked_at: null,
  groups: [],
  projects: [],
};
/** The create answer. The token is fake: the right shape (43 base64url characters), all `A`. */
export const inviteCreated: InviteCreated = { invite: pendingInvite, token: "A".repeat(43), emailed: false };

const problem = (kind: string, title: string, status: number, detail?: string): Problem => ({
  type: `urn:locksmith:problem:${kind}`,
  title,
  status,
  ...(detail ? { detail } : {}),
});
export const forbidden = problem("forbidden", "Forbidden", 403);
export const notFound = problem("not-found", "Resource not found", 404);
export const lastOwner = problem("conflict", "Conflict", 409, "the organization must keep at least one owner");

export const mcpToolSettings: McpToolSetting[] = [
  {
    layer: "hub",
    tool: "list_projects",
    description: "Projects in your org.",
    default_enabled: true,
    enabled: true,
    overridden: false,
  },
  {
    layer: "hub",
    tool: "revoke_grant",
    description: "Revoke an agent grant.",
    default_enabled: false,
    enabled: true,
    overridden: true,
  },
  {
    layer: "agent",
    tool: "relay_http_request",
    description: "Relay an HTTP request.",
    default_enabled: true,
    enabled: true,
    overridden: false,
  },
  {
    layer: "agent",
    tool: "issue_short_lived_credential",
    description: "Issue a short-lived credential.",
    default_enabled: false,
    enabled: false,
    overridden: false,
  },
];

export const mcpClients: McpClient[] = [
  {
    id: "0192f0a0-0000-7000-8000-000000000001",
    layer: "hub",
    client_id: "claude-desktop",
    principal: "user-1",
    client_name: "Claude",
    first_seen_at: "2026-01-01T00:00:00Z",
    last_seen_at: "2026-01-02T00:00:00Z",
  },
  {
    id: "0192f0a0-0000-7000-8000-000000000002",
    layer: "agent",
    client_id: "0192f0a0-0000-7000-8000-0000000000a1",
    principal: "0192f0a0-0000-7000-8000-0000000000a1",
    client_name: "",
    first_seen_at: "2026-01-01T00:00:00Z",
    last_seen_at: "2026-01-01T00:00:00Z",
    revoked_at: "2026-01-03T00:00:00Z",
  },
];

/** One binding of every kind, shaped like `GET /v1/bindings`. Non-secret fields only. */
export const bindingSummaries: BindingSummary[] = [
  { kind: "http", name: "https://api.example.com", origin: "https://api.example.com", header: "Authorization" },
  { kind: "git", name: "github.com/acme", host: "github.com", repo: "acme" },
  {
    kind: "pg",
    name: "appdb",
    host: "db.internal.example.com",
    port: 5432,
    user: "app",
    database: "appdb",
    tls: "verify-full",
  },
  {
    kind: "aws",
    name: "arn:aws:iam::123456789012:role/deploy",
    role: "arn:aws:iam::123456789012:role/deploy",
    region: "eu-west-1",
    vend: true,
    max_duration_secs: 900,
    allowed_actions: ["s3:GetObject", "s3:PutObject"],
  },
  {
    kind: "mcp",
    name: "github",
    origin: "https://api.githubcopilot.com/mcp/",
    header: "Authorization",
    default_decision: "hide",
    tools: [
      { name: "create_issue", decision: "hold" },
      { name: "delete_repository", decision: "deny" },
      { name: "list_issues", decision: "allow" },
    ],
  },
];
