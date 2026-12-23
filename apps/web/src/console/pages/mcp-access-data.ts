// MCP access across servers: what one agent gets on every server, agents by servers for a map, and the gateway's
// tool calls read back from the audit ledger. Pure helpers and the sample answers the console shows without a
// control plane, so the shapes are tested without a page.
import type {
  AgentMcpAccess,
  AuditEvent,
  McpAccessMap,
  McpRule,
  McpServer,
  McpServerTool,
} from "@locksmith/control-plane-client";
import { attrValue } from "./gateway-live";
import { sampleCheck } from "./mcp-servers-data";

type Cell = McpAccessMap["cells"][number];

/** The sample console's rows: the servers, their tools and their rules. */
export interface McpRows {
  servers: McpServer[];
  tools: Record<string, McpServerTool[]>;
  rules: Record<string, McpRule[]>;
}

const ref = (s: McpServer) => ({
  server_id: s.id,
  slug: s.slug,
  display_name: s.display_name,
  catalog_key: s.catalog_key,
  icon: s.icon,
  serving: s.enabled,
});

/** One agent on every sample server, by the sample check (rules for the agent and rules that name no one). */
export function sampleAgentAccess(rows: McpRows, agent: string, nowMs = Date.now()): AgentMcpAccess {
  return {
    agent_id: agent,
    servers: rows.servers.map((s) => {
      const c = sampleCheck(s, rows.tools[s.id] ?? [], rows.rules[s.id] ?? [], agent, nowMs);
      return { server: ref(s), reachable: c.reachable, tools: c.tools };
    }),
  };
}

/** A cell of the map from one agent's answers on one server. */
function cellOf(agentId: string, serverId: string, reachable: boolean, decisions: readonly string[]): Cell {
  const n = (d: string) => decisions.filter((x) => x === d).length;
  return {
    agent_id: agentId,
    server_id: serverId,
    reachable,
    allow: n("allow"),
    approve: n("approve"),
    hidden: n("hide"),
  };
}

/** Agents by sample servers. */
export function sampleMap(rows: McpRows, agentNames: readonly string[], nowMs = Date.now()): McpAccessMap {
  const cells: Cell[] = [];
  for (const a of agentNames)
    for (const s of sampleAgentAccess(rows, a, nowMs).servers)
      cells.push(
        cellOf(
          a,
          s.server.server_id,
          s.reachable,
          s.tools.map((t) => t.decision),
        ),
      );
  return {
    servers: rows.servers.map(ref),
    agents: agentNames.map((a) => ({ agent_id: a, name: a, person_id: null })),
    cells,
    truncated: false,
  };
}

/** The sample rules on any server that name a project, or one of `mine` (the viewer, their groups, their agents). */
export function sampleRulesNaming(rows: McpRows, scope: { projectId?: string; mine?: readonly string[] }): McpRule[] {
  const all = Object.values(rows.rules).flat();
  if (scope.projectId) return all.filter((r) => r.subject_kind === "project" && r.subject_id === scope.projectId);
  const mine = new Set(scope.mine ?? []);
  return all.filter(
    (r) =>
      (r.subject_kind === "user" || r.subject_kind === "agent" || r.subject_kind === "group") &&
      mine.has(r.subject_id ?? ""),
  );
}

/** What a map cell says: how many tools the agent calls freely and after approval, or that it sees none. */
export function cellText(c: Pick<Cell, "reachable" | "allow" | "approve">): string {
  if (!c.reachable || c.allow + c.approve === 0) return "No access";
  const parts = [c.allow ? `${c.allow} allowed` : "", c.approve ? `${c.approve} need approval` : ""].filter(Boolean);
  return parts.join(", ");
}

/** How much of the server a cell reaches: none, some tools held for approval, or tools it calls freely. */
export const cellTone = (c: Pick<Cell, "reachable" | "allow" | "approve">): "none" | "approve" | "allow" =>
  !c.reachable || c.allow + c.approve === 0 ? "none" : c.allow ? "allow" : "approve";

// ---------------------------------------------------------------------------------------------------------------
// Tool calls: `mcp.upstream_call` (before forwarding, or a refusal) and `mcp.upstream_outcome` (how it ended).

/** One tool call through the gateway, its outcome joined on. */
export interface ToolCall {
  id: string;
  at: string;
  /** The agent's id (`agent:<id>` without the prefix), or the actor as recorded. */
  agent: string;
  /** The server's slug on the gateway. */
  server: string;
  tool: string;
  /** `allow`, `hide`, `deny` or `hold`. */
  decision: string;
  /** `pending` (forwarded, no outcome yet), `ok`, `denied` or `error`. */
  outcome: string;
  /** The refusal or failure code, if any. */
  reason: string | null;
  ruleId: string | null;
}

/** An attribute as text. The ledger tags each value with its type (`{"text": "github"}`, `{"id": "evt_…"}`,
 * `{"code": "deny"}`); a bare string or number is read as it is. Anything else is not a value: `null`. */
const text = (attrs: unknown, key: string): string | null => {
  const v = attrs && typeof attrs === "object" ? attrValue({ attrs: attrs as AuditEvent["attrs"] }, key) : undefined;
  return v === undefined ? null : String(v);
};

/** Joins each call with its outcome (by `attempt_id`), newest first. An outcome whose call is not on the page is dropped. */
export function toCalls(events: readonly AuditEvent[]): ToolCall[] {
  const outcomes = new Map<string, AuditEvent>();
  for (const e of events)
    if (e.kind === "mcp.upstream_outcome") {
      const a = text(e.attrs, "attempt_id");
      if (a) outcomes.set(a, e);
    }
  return events
    .filter((e) => e.kind === "mcp.upstream_call")
    .map((e) => {
      const done = outcomes.get(e.id);
      return {
        id: e.id,
        at: e.at,
        agent: e.actor.startsWith("agent:") ? e.actor.slice(6) : e.actor,
        server: text(e.attrs, "upstream") ?? "",
        tool: text(e.attrs, "tool") ?? "unknown",
        decision: text(e.attrs, "decision") ?? "",
        outcome: done?.outcome ?? e.outcome,
        reason: text(done?.attrs, "reason") ?? text(e.attrs, "reason"),
        ruleId: text(e.attrs, "rule_id"),
      };
    })
    .sort((a, b) => b.at.localeCompare(a.at));
}

/** What became of a call, in words. */
export function callResult(c: Pick<ToolCall, "decision" | "outcome">): {
  label: string;
  tone: "ok" | "held" | "refused" | "failed" | "running";
} {
  if (c.outcome === "ok") return { label: "Done", tone: "ok" };
  if (c.outcome === "error") return { label: "Failed", tone: "failed" };
  if (c.outcome === "pending") return { label: "Running", tone: "running" };
  // No one approves a single call: a held call is not run. Its reason says what releases the tool.
  if (c.decision === "hold") return { label: "Held", tone: "held" };
  return { label: "Refused", tone: "refused" };
}

const REASONS: Record<string, string> = {
  hide: "No rule lets this agent see the tool.",
  deny: "A deny rule covers the tool.",
  hold: "Not run: the tool changed since its review, or a rule asks for approval.",
  unknown_tool: "The server has no such tool.",
  policy_unavailable: "The rules could not be read.",
  catalogue_unavailable: "The server's tool list could not be read.",
  denied: "The server refused the call.",
  denied_address: "The server's address is not allowed.",
  upstream_unreachable: "The server could not be reached.",
  secret_unavailable: "The server's secret could not be read.",
  secret_unusable: "The server's secret could not be used.",
  secret_too_short: "The server's secret is too short for the gateway to use.",
  upstream_error: "The server answered with an error.",
  upstream_unsupported: "The server asked for something the gateway does not support.",
  upstream_unauthorized: "The server refused the credential.",
  upstream_oauth_required: "The server wants an OAuth sign-in.",
  sign_in_needed: "The agent's user has to sign in to the server.",
  sign_in_unavailable: "The user's sign-in to the server could not be used.",
  upstream_timeout: "The server took too long to answer.",
  upstream_unavailable: "The server answered with an error status (HTTP 499 or above).",
  input_request_unsupported: "The server asked a question the gateway does not relay.",
  input_mode_not_allowed: "The server asked in a way the client or the server's settings do not allow.",
  input_asks_for_secret: "The server's form asked for a credential.",
  input_link_refused: "The server's link leads to a host that is not allowed.",
  input_too_large: "The server asked too many or too large questions.",
  input_state_invalid: "The answer came back for another call, or too late.",
  input_answer_invalid: "The answers did not fit the questions.",
  input_answer_holds_secret: "An answer held the server's stored credential.",
  skill_unknown: "No allowed skill has that file.",
  skill_changed: "The skill's file is not what its version says.",
  skill_too_large: "The skill is over the size limits.",
  skill_contains_secret: "The skill's file holds the server's stored credential.",
};

/** Why a call was refused or failed, in words. */
export const callReason = (reason: string | null, ruleId?: string | null) =>
  // A deny rule hides the tool: the gateway reports `hide` with the rule that did it.
  reason === "hide" && ruleId ? "A rule hides the tool from this agent." : reason ? (REASONS[reason] ?? reason) : "";

/** Calls a filter keeps: one agent, one server, or what became of it. */
export function filterCalls(
  calls: readonly ToolCall[],
  f: { agents?: readonly string[]; servers?: readonly string[]; result?: "all" | "refused" | "held" | "done" },
): ToolCall[] {
  return calls.filter((c) => {
    if (f.agents?.length && !f.agents.includes(c.agent)) return false;
    if (f.servers?.length && !f.servers.includes(c.server)) return false;
    const tone = callResult(c).tone;
    if (f.result === "refused") return tone === "refused" || tone === "failed";
    if (f.result === "held") return tone === "held";
    if (f.result === "done") return tone === "ok";
    return true;
  });
}

/** Attributes tagged with their type, the way `GET /v1/audit/events` returns them. */
function typed(attrs: Record<string, string>): AuditEvent["attrs"] {
  const tag = (k: string) => (k.endsWith("_id") ? "id" : k === "decision" || k === "reason" ? "code" : "text");
  return Object.fromEntries(Object.entries(attrs).map(([k, v]) => [k, { [tag(k)]: v }])) as AuditEvent["attrs"];
}

/** A few sample calls, as the ledger lists them, for the console without a control plane. */
export function sampleCallEvents(nowMs = Date.now()): AuditEvent[] {
  const at = (minutes: number) => new Date(nowMs - minutes * 60_000).toISOString();
  let seq = 900;
  const ev = (
    kind: string,
    minutes: number,
    actor: string,
    outcome: string,
    attrs: Record<string, string>,
  ): AuditEvent => {
    seq += 1;
    return {
      id: `evt_sample${seq}`,
      seq,
      at: at(minutes),
      kind,
      actor: `agent:${actor}`,
      outcome,
      category: "gateway",
      target: null,
      digest: "",
      prev_digest: "",
      attrs: typed(attrs),
    };
  };
  const ok = (min: number, agent: string, tool: string) => {
    const call = ev("mcp.upstream_call", min, agent, "pending", {
      upstream: "github",
      tool,
      decision: "allow",
      rule_id: "rule-1",
    });
    return [
      call,
      ev("mcp.upstream_outcome", min - 0.1, agent, "ok", {
        upstream: "github",
        tool,
        decision: "allow",
        attempt_id: call.id,
      }),
    ];
  };
  return [
    ...ok(3, "claude-laptop", "get_issue"),
    ...ok(9, "review-bot", "list_pull_requests"),
    ev("mcp.upstream_call", 14, "claude-laptop", "denied", {
      upstream: "github",
      tool: "delete_repository",
      decision: "deny",
      reason: "deny",
      rule_id: "rule-2",
    }),
    ev("mcp.upstream_call", 22, "ci-deploy", "denied", {
      upstream: "github",
      tool: "merge_pull_request",
      decision: "hold",
      reason: "hold",
    }),
    ev("mcp.upstream_call", 40, "codex-billing", "denied", {
      upstream: "github",
      tool: "create_issue",
      decision: "hide",
      reason: "hide",
    }),
    ...ok(65, "claude-laptop", "list_pull_requests"),
  ];
}
