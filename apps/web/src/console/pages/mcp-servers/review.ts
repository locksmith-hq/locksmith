// Tools that changed since a user reviewed them.
import type {
  McpAccessCheck,
  McpChangeException,
  McpChangePolicy,
  McpServerTool,
} from "@locksmith/control-plane-client";
import { RANK, type Operation } from "./rules";

type Hints = Pick<McpServerTool, "read_only_hint" | "destructive_hint">;

/** The operation a server's own hints point to: only its word, never a review. `null` when they don't settle it. */
function hintedOperation(t: Hints): Operation | null {
  // The more careful reading wins when a server says both.
  if (t.destructive_hint) return "destructive";
  if (t.read_only_hint) return "read";
  // MCP takes a tool that is not read-only as possibly destructive unless the server says it isn't: a reviewer picks.
  return t.destructive_hint === false ? "write" : null;
}

/** The operation a tool shows: the one a reviewer gave it, else the one its hints point to, still to be reviewed. */
export const operationOf = (t: Hints & Pick<McpServerTool, "risk">): Operation | null =>
  t.risk === "unreviewed" ? hintedOperation(t) : t.risk;

/** The operation the server hints at when it is more dangerous than the one a reviewer gave the tool. */
export function hintsAbove(t: Hints & Pick<McpServerTool, "risk">): Operation | null {
  const hinted = hintedOperation(t);
  return t.risk !== "unreviewed" && hinted && RANK[hinted] > RANK[t.risk] ? hinted : null;
}

/** What a server can change on a tool, and what that means. */
export type ChangeKind = "description" | "schema" | "hints";
export type OnChange = McpChangePolicy[ChangeKind];
export const CHANGE_KINDS: { id: ChangeKind; label: string; about: string }[] = [
  { id: "description", label: "Description", about: "The text agents read about the tool is different." },
  {
    id: "schema",
    label: "Breaking schema change",
    about:
      "A parameter was removed, became required, or takes other values. A new one that agents may leave out doesn't count.",
  },
  { id: "hints", label: "Server hints", about: "A read-only or destructive hint was changed, added or removed." },
];
export const ON_CHANGE: { id: OnChange; label: string }[] = [
  { id: "hold", label: "Hold calls" },
  { id: "run", label: "Keep running" },
];

/** How a server starts: every kind of change holds calls, for every agent. */
export const HOLD_ALL: McpChangePolicy = { description: "hold", schema: "hold", hints: "hold", exceptions: [] };

type Changed = Pick<McpServerTool, "changed_at" | "schema_changed_at" | "hints_changed_at" | "reviewed_at">;

/** What the server changed on a tool since anyone last reviewed it. */
export function changesSinceReview(t: Changed): ChangeKind[] {
  const seen = t.reviewed_at ? Date.parse(t.reviewed_at) : -Infinity;
  const at = { description: t.changed_at, schema: t.schema_changed_at, hints: t.hints_changed_at };
  return CHANGE_KINDS.map((k) => k.id).filter((k) => !!at[k] && Date.parse(at[k]) > seen);
}

export const changedSinceReview = (t: Changed): boolean => changesSinceReview(t).length > 0;

/** When the newest of a tool's changes came. */
export const lastChange = (t: Changed): string | null =>
  [t.changed_at, t.schema_changed_at, t.hints_changed_at].reduce<string | null>(
    (a, b) => (b && (!a || Date.parse(b) > Date.parse(a)) ? b : a),
    null,
  );

/** Whether a setting holds the calls to a changed tool. An exception is a setting of its own. */
export const holdsChanges = (p: Pick<McpChangePolicy, ChangeKind>, t: Changed): boolean =>
  changesSinceReview(t).some((k) => p[k] === "hold");

/** The change settings as the API takes them, with one exception added or taken away. */
export const policyWith = (p: McpChangePolicy, e: McpChangeException): McpChangePolicy => ({
  ...p,
  exceptions: [...p.exceptions.filter((x) => !sameSubject(x, e)), e],
});
export const policyWithout = (p: McpChangePolicy, e: McpChangeException): McpChangePolicy => ({
  ...p,
  exceptions: p.exceptions.filter((x) => !sameSubject(x, e)),
});
type Who = Pick<McpChangeException, "subject_kind" | "subject_id">;
export const sameSubject = (a: Who, b: Who) => a.subject_kind === b.subject_kind && a.subject_id === b.subject_id;

/** The server's hints that changed, old next to new. A hint the server does not give is "Not stated", not a no. */
export function hintChanges(
  t: Pick<
    McpServerTool,
    "read_only_hint" | "destructive_hint" | "previous_read_only_hint" | "previous_destructive_hint"
  >,
): { label: string; before: string; now: string }[] {
  const word = (v: boolean | null) => (v === null ? "Not stated" : v ? "Yes" : "No");
  return [
    { label: "Read-only", before: word(t.previous_read_only_hint), now: word(t.read_only_hint) },
    { label: "Destructive", before: word(t.previous_destructive_hint), now: word(t.destructive_hint) },
  ].filter((h) => h.before !== h.now);
}

/** How many tools wait for a person's eye: not reviewed yet, or changed since. */
export const toolsToReview = (tools: readonly McpServerTool[]): number =>
  tools.filter((t) => t.risk === "unreviewed" || changedSinceReview(t)).length;

/** The Tools tab's notices: tools no one reviewed yet, and tools that changed since their review. */
export function toolNotices(
  tools: readonly McpServerTool[],
  admin: boolean,
  policy: McpChangePolicy = HOLD_ALL,
): string[] {
  const changed = tools.filter(changedSinceReview);
  const held = changed.filter((t) => holdsChanges(policy, t)).length;
  const running = changed.length - held;
  const fresh = tools.filter((t) => t.risk === "unreviewed" && !changedSinceReview(t)).length;
  const who = admin ? "you review" : "an owner or admin reviews";
  const but = policy.exceptions.length ? " Some agents have an exception in Controls." : "";
  const out: string[] = [];
  if (held > 0)
    out.push(
      (held === 1
        ? `1 tool changed since its review, so its calls are held until ${who} it again.`
        : `${held} tools changed since their review, so their calls are held until ${who} them again.`) + but,
    );
  if (running > 0)
    out.push(
      (running === 1
        ? "1 tool changed since its review. Its calls keep running, as this server's settings say."
        : `${running} tools changed since their review. Their calls keep running, as this server's settings say.`) +
        but,
    );
  if (fresh > 0)
    out.push(
      fresh === 1
        ? "1 tool not reviewed yet. Until then only a rule that names it, or covers all tools, reaches it."
        : `${fresh} tools not reviewed yet. Until then only a rule that names them, or covers all tools, reaches them.`,
    );
  return out;
}

/**
 * A server's skills reach the access rules as catalogue entries named `skill.<name>` (the gateway's
 * `mcp_upstream::skills`): the Skills tab shows them and the Tools tab leaves them out.
 */
const SKILL_PREFIX = "skill.";
export const isSkill = (t: Pick<McpServerTool, "name">): boolean => t.name.startsWith(SKILL_PREFIX);
/** A skill's own name, without the prefix it has as a rule target. */
export const skillName = (t: Pick<McpServerTool, "name">): string =>
  isSkill(t) ? t.name.slice(SKILL_PREFIX.length) : t.name;

/** The Skills tab's notices: a new version of a skill is hidden from agents until it is reviewed again. */
export function skillNotices(skills: readonly McpServerTool[], admin: boolean): string[] {
  const changed = skills.filter(changedSinceReview).length;
  const fresh = skills.filter((t) => t.risk === "unreviewed" && !changedSinceReview(t)).length;
  const who = admin ? "you review" : "an owner or admin reviews";
  const out: string[] = [];
  if (changed > 0)
    out.push(
      changed === 1
        ? `1 skill has a new version since its review, so agents do not get it until ${who} it again.`
        : `${changed} skills have a new version since their review, so agents do not get them until ${who} them again.`,
    );
  if (fresh > 0)
    out.push(
      fresh === 1
        ? "1 skill not reviewed yet. Until then only a rule that names it, or covers all tools, gives it to agents."
        : `${fresh} skills not reviewed yet. Until then only a rule that names them, or covers all tools, gives them to agents.`,
    );
  return out;
}

/** Tools needing a person's eye first (not reviewed, or changed since), then by name. */
export function toolsInReviewOrder(tools: readonly McpServerTool[]): McpServerTool[] {
  const rank = (t: McpServerTool) => (changedSinceReview(t) ? 0 : t.risk === "unreviewed" ? 1 : 2);
  return [...tools].sort((a, b) => rank(a) - rank(b) || a.name.localeCompare(b.name));
}

export const decisionLabel = (d: McpAccessCheck["tools"][number]["decision"]) =>
  d === "allow" ? "Allowed" : d === "approve" ? "Held" : "Hidden";
