// The rules on a server's tools, in the words the pages use.
import type {
  McpAccessPreview,
  McpDefaultAccess,
  McpDefaultEffect,
  McpGrantMax,
  McpRule,
  McpToolRisk,
  NewMcpRule,
} from "@locksmith/control-plane-client";
import { lowerFirst } from "../../words";
import { dayField } from "../../time";

export type SubjectKind = McpRule["subject_kind"];
export type Effect = McpRule["effect"];
export type ToolsKind = McpRule["tools"];
export type RuleRisk = NonNullable<McpRule["risk_max"]>;

/** The problem type the API answers with when the plan lacks a feature (403). */
export const PLAN_FEATURE = "urn:locksmith:problem:plan-feature";

/** The problem type on an error from `send`, if the API sent one. */
export const problemOf = (e: unknown): string | undefined =>
  (e as { problem?: { type?: string } } | null)?.problem?.type;

/** What a tool does: the API calls it the tool's risk. */
export type Operation = Exclude<McpToolRisk, "unreviewed">;
export const OPERATIONS: { id: Operation; label: string }[] = [
  { id: "read", label: "Query" },
  { id: "write", label: "Mutation" },
  { id: "destructive", label: "Delete" },
];
export const operationLabel = (o: Operation) => OPERATIONS.find((x) => x.id === o)?.label ?? o;

/** The operations a rule can cover: MCP's own hints tell queries from mutations, and a reviewer confirms. */
export const KIND_CHOICES: { id: Operation; label: string }[] = [
  { id: "read", label: "Queries only" },
  { id: "write", label: "Queries and mutations" },
  { id: "destructive", label: "Everything, including deletes" },
];

export const GRANT_MAX: { id: McpGrantMax; label: string }[] = [
  { id: "none", label: "Nothing" },
  { id: "read", label: "Queries only" },
  { id: "write", label: "Queries and mutations" },
  { id: "destructive", label: "Everything, including deletes" },
];
export const grantMaxLabel = (g: McpGrantMax) => GRANT_MAX.find((x) => x.id === g)?.label ?? g;
export const GRANT_MAX_ABOUT =
  "The most a project's admins may allow their own project's agents on this server. Owners and admins are not limited.";

export const EFFECTS: { id: Effect; label: string; about: string }[] = [
  { id: "allow", label: "Allow", about: "Agents can call these tools." },
  {
    id: "approve",
    label: "Needs approval",
    about: "Agents see these tools, and each call waits until a user approves it.",
  },
  { id: "deny", label: "Deny", about: "Hidden and refused." },
];
export const effectLabel = (e: Effect) => EFFECTS.find((x) => x.id === e)?.label ?? e;

// ---------------------------------------------------------------------------------------------------------------
// Default access: what agents get on a tool no exception covers.

export const DEFAULT_EFFECTS: { id: McpDefaultEffect; label: string }[] = [
  { id: "allow", label: "Allowed" },
  { id: "approve", label: "Needs approval" },
  { id: "hide", label: "Hidden" },
];
export const defaultEffectLabel = (e: McpDefaultEffect) => DEFAULT_EFFECTS.find((x) => x.id === e)?.label ?? e;

export type CallerKind = keyof McpDefaultAccess;
export type ReviewedRisk = keyof McpDefaultAccess["user_agents"];
export const CALLER_KINDS: { id: CallerKind; label: string; about: string }[] = [
  { id: "user_agents", label: "Users' agents", about: "Agents a user connected, like Claude Code or Cursor." },
  {
    id: "agent_identities",
    label: "Agent identities",
    about: "Agents that run for the workspace with no user behind them.",
  },
];
export const REVIEWED_RISKS: { id: ReviewedRisk; label: string }[] = [
  { id: "read", label: "Queries" },
  { id: "write", label: "Mutations" },
  { id: "destructive", label: "Deletes" },
];

/** Nothing open: how a server starts when nobody chose defaults. */
export const HIDE_ALL: McpDefaultAccess = {
  user_agents: { read: "hide", write: "hide", destructive: "hide" },
  agent_identities: { read: "hide", write: "hide", destructive: "hide" },
};

/** What the connect form suggests: people's agents may read; everything else waits for an exception. */
export const SUGGESTED_DEFAULTS: McpDefaultAccess = {
  user_agents: { read: "allow", write: "hide", destructive: "hide" },
  agent_identities: { read: "hide", write: "hide", destructive: "hide" },
};

export const sameDefaults = (a: McpDefaultAccess, b: McpDefaultAccess) =>
  CALLER_KINDS.every((k) => REVIEWED_RISKS.every((r) => a[k.id][r.id] === b[k.id][r.id]));

/** The defaults in one line, for a card or a confirmation: "Users' agents: read allowed. Agent identities: nothing." */
export function defaultsSummary(d: McpDefaultAccess): string {
  return CALLER_KINDS.map((k) => {
    const open = REVIEWED_RISKS.filter((r) => d[k.id][r.id] !== "hide").map(
      (r) => `${r.label.toLowerCase()} ${d[k.id][r.id] === "allow" ? "allowed" : "with approval"}`,
    );
    return `${k.label}: ${open.length ? open.join(", ") : "nothing"}.`;
  }).join(" ");
}

/** What a preview found, in a sentence. */
export function previewSummary(p: McpAccessPreview): string {
  if (p.changes.length === 0) return "No agent gains or loses a tool.";
  const gains = p.changes.filter((c) => c.after !== "hide" && c.before === "hide").length;
  const losses = p.changes.filter((c) => c.after === "hide" && c.before !== "hide").length;
  const other = p.changes.length - gains - losses;
  const parts = [
    gains ? `${gains} ${gains === 1 ? "tool opens" : "tools open"}` : "",
    losses ? `${losses} ${losses === 1 ? "tool closes" : "tools close"}` : "",
    other ? `${other} ${other === 1 ? "tool changes" : "tools change"} between allowed and needs approval` : "",
  ].filter(Boolean);
  const who = p.agents_changed === 1 ? "1 agent" : `${p.agents_changed} agents`;
  return `${who}: ${parts.join(", ")}${p.truncated ? " (more than listed)" : ""}.`;
}

/** Who a rule is for, most specific first: the order in which the gateway lets one level decide. */
export const SUBJECTS: { id: SubjectKind; label: string; named: boolean }[] = [
  { id: "agent", label: "An agent", named: true },
  { id: "user", label: "A user's agents", named: true },
  { id: "group", label: "A group's agents", named: true },
  { id: "project", label: "A project's agents", named: true },
  { id: "user_agents", label: "All users' agents", named: false },
  { id: "agent_identities", label: "All agent identities", named: false },
  { id: "everyone", label: "Every agent", named: false },
];
const subjectNamed = (k: SubjectKind) => SUBJECTS.find((s) => s.id === k)?.named ?? false;

/** A rule's subject in words. `name` turns an id into what the console shows (an email, an agent's name...). */
export function subjectLabel(
  r: Pick<McpRule, "subject_kind" | "subject_id">,
  name: (kind: SubjectKind, id: string) => string = (_, id) => id,
): string {
  const id = r.subject_id ?? "";
  switch (r.subject_kind) {
    case "everyone":
      return "Every agent";
    case "user_agents":
      return "All users' agents";
    case "agent_identities":
      return "All agent identities";
    case "user":
      return `${name("user", id)}'s agents`;
    case "group":
      return `Group ${name("group", id)}`;
    case "project":
      return `Project ${name("project", id)}`;
    case "agent":
      return `Agent ${name("agent", id)}`;
  }
}

/** Which tools a rule covers, in words. */
export function toolsLabel(r: Pick<McpRule, "tools" | "risk_max" | "tool_names">): string {
  if (r.tools === "all") return "All tools";
  if (r.tools === "risk") return KIND_CHOICES.find((k) => k.id === (r.risk_max ?? "read"))?.label ?? "Queries only";
  const n = r.tool_names.length;
  if (n <= 3) return r.tool_names.join(", ");
  return `${r.tool_names.slice(0, 2).join(", ")} and ${n - 2} more`;
}

/** A rule in one line: "Needs approval: all tools". */
export const ruleLabel = (r: Pick<McpRule, "effect" | "tools" | "risk_max" | "tool_names">) =>
  `${effectLabel(r.effect)}: ${r.tools === "named" ? toolsLabel(r) : lowerFirst(toolsLabel(r))}`;

/** A subject inside a sentence ("…, for every agent"): names keep their case. */
export const subjectInText = (
  r: Pick<McpRule, "subject_kind" | "subject_id">,
  name?: (kind: SubjectKind, id: string) => string,
) => (r.subject_kind === "user" ? subjectLabel(r, name) : lowerFirst(subjectLabel(r, name)));

export interface SubjectGroup {
  key: string;
  kind: SubjectKind;
  id: string | null;
  rules: McpRule[];
}

/** Rules grouped by who they are for, most specific subject first; within a subject, deny first, then newest. */
export function rulesBySubject(rules: readonly McpRule[]): SubjectGroup[] {
  const order = (k: SubjectKind) => SUBJECTS.findIndex((s) => s.id === k);
  const effectOrder: Record<Effect, number> = { deny: 0, approve: 1, allow: 2 };
  const by = new Map<string, SubjectGroup>();
  for (const r of rules) {
    const key = `${r.subject_kind}:${r.subject_id ?? ""}`;
    const g = by.get(key) ?? { key, kind: r.subject_kind, id: r.subject_id, rules: [] };
    g.rules.push(r);
    by.set(key, g);
  }
  return [...by.values()]
    .map((g) => ({
      ...g,
      rules: [...g.rules].sort(
        (a, b) => effectOrder[a.effect] - effectOrder[b.effect] || b.created_at.localeCompare(a.created_at),
      ),
    }))
    .sort((a, b) => order(a.kind) - order(b.kind) || (a.id ?? "").localeCompare(b.id ?? ""));
}

/** A rule's expiry has passed: the gateway ignores it. */
export const expired = (r: Pick<McpRule, "expires_at">, nowMs = Date.now()) =>
  r.expires_at !== null && Date.parse(r.expires_at) <= nowMs;

/** The add-rule form, as typed. */
export interface RuleForm {
  subjectKind: SubjectKind;
  subjectId: string;
  tools: ToolsKind;
  riskMax: RuleRisk;
  toolNames: string[];
  effect: Effect;
  /** A deny that wins over every other rule. Off makes it an exception a more specific allow can carve tools out of. */
  guardrail: boolean;
  /** `YYYY-MM-DD`, or empty for no expiry. */
  expires: string;
  reason: string;
}

export const blankRule = (): RuleForm => ({
  subjectKind: "agent",
  subjectId: "",
  tools: "risk",
  riskMax: "read",
  toolNames: [],
  effect: "allow",
  guardrail: true,
  expires: "",
  reason: "",
});

type RuleField = "subject" | "tools" | "expires";

/** A day in the viewer's own time zone, from the browser, as YYYY-MM-DD: what a date field holds. */
export const localDay = (d: Date = new Date()) => dayField(d);
/** The last second of a YYYY-MM-DD day in the viewer's own time zone, as the instant the API stores. */
export function endOfLocalDay(day: string): string {
  const [y, m, d] = day.split("-").map(Number);
  return new Date(y!, m! - 1, d!, 23, 59, 59).toISOString();
}

export function ruleProblems(f: RuleForm, today = localDay()) {
  const out: Partial<Record<RuleField, string>> = {};
  if (subjectNamed(f.subjectKind) && !f.subjectId) out.subject = "Choose who the rule is for.";
  if (f.tools === "named" && f.toolNames.length === 0) out.tools = "Pick at least one tool.";
  if (f.expires && f.expires <= today) out.expires = "Pick a day after today.";
  return out;
}

/** The create body; `idOf` turns the picked name into the API's id. The expiry is the end of the chosen day, local time. */
export function newRuleBody(f: RuleForm, idOf: (kind: SubjectKind, key: string) => string = (_, k) => k): NewMcpRule {
  return {
    subject_kind: f.subjectKind,
    ...(subjectNamed(f.subjectKind) ? { subject_id: idOf(f.subjectKind, f.subjectId) } : {}),
    tools: f.tools,
    ...(f.tools === "risk" ? { risk_max: f.riskMax } : {}),
    ...(f.tools === "named" ? { tool_names: f.toolNames } : {}),
    effect: f.effect,
    ...(f.effect === "deny" && !f.guardrail ? { guardrail: false } : {}),
    ...(f.expires ? { expires_at: endOfLocalDay(f.expires) } : {}),
    ...(f.reason.trim() ? { reason: f.reason.trim() } : {}),
  };
}

export const RANK: Record<McpToolRisk, number> = { unreviewed: 0, read: 1, write: 2, destructive: 3 };
