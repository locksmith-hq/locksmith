// Sample servers, and how the sample decides a call.
import type {
  McpAccessCheck,
  McpAccessPreview,
  McpAccountList,
  McpDefaultAccess,
  McpRegistryServer,
  McpRule,
  McpServer,
  McpServerTool,
  McpToolRisk,
} from "@locksmith/control-plane-client";
import { RANK, SUGGESTED_DEFAULTS, expired, type Effect } from "./rules";
import { HOLD_ALL, changedSinceReview, holdsChanges, isSkill } from "./review";

// ---------------------------------------------------------------------------------------------------------------
// Sample data, for the console without a control plane. It runs the same rules as the gateway, simplified.

const T0 = "2026-12-01T09:00:00Z";
/** A few made-up servers, as the control plane lists the MCP Registry's. */
export const SAMPLE_REGISTRY: McpRegistryServer[] = [
  { name: "com.example/calendar", title: "Calendar", description: "Meetings, rooms and free time.", header: null },
  { name: "com.example/notes", title: "Team Notes", description: "Notes for teams.", header: "Authorization" },
  { name: "io.github.example/weather", title: "Weather", description: "Forecasts by city.", header: null },
].map((e) => ({
  ...e,
  listing_id: e.name,
  publisher: e.name.startsWith("io.github.") ? "example" : "example.com",
  version: "1.0.0",
  url: `https://${e.name.split("/")[1]}.example.com/mcp`,
  website_url: "https://example.com",
  repository_url: null,
  header_is_credential: !!e.header,
  header_hint: null,
  icon: null,
  publisher_proof: e.name.startsWith("io.github.") ? ("github" as const) : ("domain" as const),
  updated_at: T0,
  deprecated: false,
  deprecation_note: null,
}));

const tool = (name: string, risk: McpToolRisk, extra: Partial<McpServerTool> = {}): McpServerTool => ({
  name,
  title: null,
  description: null,
  previous_description: null,
  read_only_hint: risk === "read" ? true : null,
  destructive_hint: risk === "destructive" ? true : null,
  risk,
  reviewed_by: risk === "unreviewed" ? null : "tomer@acme.example",
  reviewed_at: risk === "unreviewed" ? null : T0,
  first_seen: T0,
  last_seen: "2026-12-10T12:00:00Z",
  changed_at: null,
  schema_changed_at: null,
  schema_changes: [],
  parameter_changes: [],
  hints_changed_at: null,
  previous_read_only_hint: null,
  previous_destructive_hint: null,
  ...extra,
});

interface SampleState {
  servers: McpServer[];
  tools: Record<string, McpServerTool[]>;
  rules: Record<string, McpRule[]>;
  /** The viewer's own accounts at each server that signs users in with OAuth, and their agents. */
  accounts: Record<string, McpAccountList>;
}

export function sampleState(secretId: string | null = null): SampleState {
  const github: McpServer = {
    id: "srv-github",
    slug: "github",
    display_name: "GitHub",
    catalog_key: "github",
    url: "https://api.githubcopilot.com/mcp/",
    auth: "secret_header",
    secret_id: secretId,
    secret_version: null,
    header: "Authorization",
    template: "Bearer {secret}",
    require_secret_grant: false,
    enabled: true,
    project_grant_max: "read",
    default_access: SUGGESTED_DEFAULTS,
    steward_group_id: null,
    icon: null,
    status: "active",
    checked_at: T0,
    check_problem: null,
    disconnected_at: null,
    last_used_at: "2026-12-10T12:00:00Z",
    credential_hidden: false,
    my_sign_in: null,
    user_input: { forms: true, links: false, link_domains: [], dynamic_skills: false },
    when_tool_changes: {
      ...HOLD_ALL,
      exceptions: [
        { subject_kind: "agent", subject_id: "ci-deploy", description: "run", schema: "hold", hints: "hold" },
      ],
    },
    created_by: "tomer@acme.example",
    created_at: T0,
    updated_at: T0,
  };
  const notion: McpServer = {
    ...github,
    id: "srv-notion",
    slug: "notion",
    display_name: "Notion",
    catalog_key: "notion",
    url: "https://mcp.notion.com/mcp",
    auth: "oauth",
    secret_id: null,
    header: null,
    template: null,
    my_sign_in: "connected",
    when_tool_changes: HOLD_ALL,
    last_used_at: null,
  };
  return {
    servers: [github, notion],
    tools: {
      [notion.id]: [
        tool("search", "read", { description: "Search pages and databases." }),
        tool("create_page", "write", { description: "Create a page." }),
      ],
      [github.id]: [
        tool("get_issue", "read", {
          description:
            "Get the details of one issue in a repository: its title, body, state, labels, assignees and milestone, who opened it and when, and how many comments it has. Give the owner, the repository and the issue number. Use list_issues first when the number is not known, and get_issue_comments to read the discussion under it.",
        }),
        tool("list_pull_requests", "read", { description: "List the pull requests of a repository." }),
        tool("create_issue", "write", { description: "Open a new issue in a repository." }),
        tool("merge_pull_request", "write", {
          changed_at: "2026-12-09T10:00:00Z",
          schema_changed_at: "2026-12-09T10:00:00Z",
          schema_changes: ["commit_title: now required", "force: removed", "merge_method: now required"],
          parameter_changes: [
            { name: "commit_title", change: "added", required: true, was_required: null, details: [] },
            { name: "force", change: "removed", required: null, was_required: false, details: [] },
            { name: "merge_method", change: "changed", required: true, was_required: false, details: [] },
            { name: "commit_message", change: "added", required: false, was_required: null, details: [] },
          ],
          hints_changed_at: "2026-12-09T10:00:00Z",
          previous_read_only_hint: false,
          previous_destructive_hint: false,
          read_only_hint: false,
          description: "Merge a pull request, then delete its branch.",
          previous_description: "Merge a pull request.",
          destructive_hint: true,
        }),
        tool("delete_repository", "destructive", { description: "Delete a repository and everything in it." }),
        tool("run_workflow", "unreviewed", {
          read_only_hint: null,
          description: "Start a GitHub Actions workflow run on a branch.",
        }),
      ],
    },
    accounts: {
      [notion.id]: {
        items: [
          { id: "acc-work", name: "Work", is_default: true, status: "connected", signed_in_at: T0 },
          { id: "acc-personal", name: "Personal", is_default: false, status: "needs_sign_in", signed_in_at: T0 },
        ],
        agents: [
          { agent_id: "claude-laptop", name: "claude-laptop", account_id: null },
          { agent_id: "cursor", name: "cursor", account_id: "acc-personal" },
        ],
      },
    },
    rules: {
      [notion.id]: [],
      [github.id]: [
        {
          id: "rule-1",
          server_id: github.id,
          subject_kind: "agent",
          subject_id: "ci-deploy",
          tools: "named",
          risk_max: null,
          tool_names: ["create_issue", "list_pull_requests"],
          effect: "allow",
          guardrail: false,
          expires_at: null,
          reason: "The deploy pipeline files an issue when a release fails.",
          created_by: "tomer@acme.example",
          created_at: T0,
          request_id: null,
        },
        {
          id: "rule-2",
          server_id: github.id,
          subject_kind: "everyone",
          subject_id: null,
          tools: "named",
          risk_max: null,
          tool_names: ["delete_repository"],
          effect: "deny",
          guardrail: true,
          expires_at: null,
          reason: "Nobody deletes a repository through an agent.",
          created_by: "tomer@acme.example",
          created_at: T0,
          request_id: null,
        },
      ],
    },
  };
}

/** Whether a rule covers a tool. A risk rule never covers a tool nobody reviewed. */
function covers(r: McpRule, t: McpServerTool): boolean {
  if (r.tools === "all") return true;
  if (r.tools === "named") return r.tool_names.includes(t.name);
  return t.risk !== "unreviewed" && RANK[t.risk] <= RANK[r.risk_max ?? "read"];
}

/**
 * The sample console's check for an agent: rules for that agent and every rule that names no one apply, so the page
 * can show how a check reads. Every sample agent is a person's agent. The control plane answers the real one, with
 * people, groups and projects too. Sample data only: connected, the pages ask the access
 * endpoints and never call this; it is not a copy of the server's decision to keep in step, only enough to make
 * the sample read right.
 */
export function sampleCheck(
  server: McpServer,
  tools: readonly McpServerTool[],
  rules: readonly McpRule[],
  agent: string,
  nowMs = Date.now(),
  defaults: McpDefaultAccess = server.default_access,
): McpAccessCheck {
  const level = (r: McpRule) => (r.subject_kind === "agent" ? 0 : r.subject_kind === "everyone" ? 2 : 1);
  const applies = rules.filter(
    (r) =>
      !expired(r, nowMs) &&
      ((r.subject_kind === "agent" && r.subject_id === agent) ||
        r.subject_kind === "everyone" ||
        r.subject_kind === "user_agents"),
  );
  // The agent's own setting for changed tools, then the one for every user's agents, then the server's.
  const policy = server.when_tool_changes;
  const mine =
    policy.exceptions.find((e) => e.subject_kind === "agent" && e.subject_id === agent) ??
    policy.exceptions.find((e) => e.subject_kind === "user_agents") ??
    policy;
  const held = (t: McpServerTool) => (isSkill(t) ? changedSinceReview(t) : holdsChanges(mine, t));
  const strict = (e: Effect) => (e === "deny" ? 2 : e === "approve" ? 1 : 0);
  const plain = tools.map((t) => {
    if (!server.enabled) return { name: t.name, decision: "hide" as const, rule_id: null, reason: "server_off" };
    const hit = applies.filter((r) => covers(r, t));
    const guard = hit.find((r) => r.effect === "deny" && r.guardrail);
    if (guard) return { name: t.name, decision: "hide" as const, rule_id: guard.id, reason: "denied" };
    if (!hit.length) {
      const d = t.risk === "unreviewed" ? "hide" : defaults.user_agents[t.risk];
      if (d === "hide") return { name: t.name, decision: "hide" as const, rule_id: null, reason: "no_rule" };
      return {
        name: t.name,
        decision: d === "approve" ? ("approve" as const) : ("allow" as const),
        rule_id: null,
        reason: "default",
      };
    }
    const top = Math.min(...hit.map(level));
    const sel = (r: McpRule) => (r.tools === "named" ? 0 : r.tools === "risk" ? 1 : 2);
    const best = hit
      .filter((r) => level(r) === top)
      .sort((a, b) => sel(a) - sel(b) || strict(b.effect) - strict(a.effect))[0]!;
    if (best.effect === "deny") return { name: t.name, decision: "hide" as const, rule_id: best.id, reason: "denied" };
    return {
      name: t.name,
      decision: best.effect === "approve" ? ("approve" as const) : ("allow" as const),
      rule_id: best.id,
      reason: null,
    };
  });
  // A tool held because it changed waits for a user even where a rule allows it.
  const answers = plain.map((a, i) =>
    a.decision === "allow" && held(tools[i]!)
      ? { ...a, decision: "approve" as const, held_for_change: true }
      : { ...a, held_for_change: false },
  );
  return { reachable: server.enabled && answers.some((a) => a.decision !== "hide"), tools: answers };
}

/** The sample console's preview: every sample agent on every tool, before and after the change. */
export function samplePreview(
  server: McpServer,
  tools: readonly McpServerTool[],
  rules: readonly McpRule[],
  agentNames: readonly string[],
  change: { default_access?: McpDefaultAccess | null; add_rule?: McpRule | null; remove_rule_id?: string | null },
  nowMs = Date.now(),
): McpAccessPreview {
  const after = [...rules.filter((r) => r.id !== change.remove_rule_id), ...(change.add_rule ? [change.add_rule] : [])];
  const afterDefaults = change.default_access ?? server.default_access;
  const decisions = (rs: readonly McpRule[], d: McpDefaultAccess, agent: string) =>
    sampleCheck(server, tools, rs, agent, nowMs, d).tools;
  const changes: McpAccessPreview["changes"] = [];
  let agentsChanged = 0;
  for (const agent of agentNames) {
    const before = decisions(rules, server.default_access, agent);
    const now = decisions(after, afterDefaults, agent);
    let moved = false;
    before.forEach((b, i) => {
      const a = now[i]!;
      if (a.decision !== b.decision) {
        moved = true;
        changes.push({ agent_id: agent, agent_name: agent, tool: b.name, before: b.decision, after: a.decision });
      }
    });
    if (moved) agentsChanged++;
  }
  const unchangedBy = after
    .filter((r) => r.id !== change.add_rule?.id)
    .filter((r) =>
      agentNames.every((agent) => {
        const withIt = decisions(after, afterDefaults, agent);
        const without = decisions(
          after.filter((o) => o.id !== r.id),
          afterDefaults,
          agent,
        );
        return withIt.every((w, i) => w.decision === without[i]!.decision);
      }),
    )
    .map((r) => r.id);
  return {
    changes,
    agents_changed: agentsChanged,
    agents_checked: agentNames.length,
    truncated: false,
    unchanged_by: unchangedBy,
  };
}
