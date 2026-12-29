// MCP servers (the gateway's access model): the upstream MCP servers the org connected, the risk a person gave each of
// their tools, and the rules that say which agents may call which tools. Pure helpers and the sample data the console
// shows without a control plane, so the shapes are tested without a page.
import { localDateTime } from "../time";
import type {
  McpAccountList,
  McpProbe,
  McpRegistryServer,
  McpAccessCheck,
  McpAccessPreview,
  McpCatalogEntry,
  McpChangeException,
  McpChangePolicy,
  McpDefaultAccess,
  McpDefaultEffect,
  McpGrantMax,
  McpRule,
  McpServer,
  McpServerPatch,
  McpServerTool,
  McpToolRisk,
  NewMcpRule,
  NewMcpServer,
} from "@locksmith/control-plane-client";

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

const lowerFirst = (s: string) => s.charAt(0).toLowerCase() + s.slice(1);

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

/** A slug for a server's address on the gateway (`/mcp/upstream/<slug>`): lower case, digits and dashes, 32 at most. */
export function slugify(name: string, taken: readonly string[] = []): string {
  const base =
    name
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, "-")
      .replace(/^-+|-+$/g, "")
      .slice(0, 28)
      .replace(/-+$/, "") || "server";
  if (!taken.includes(base)) return base;
  for (let i = 2; ; i++) if (!taken.includes(`${base}-${i}`)) return `${base}-${i}`;
}
const SLUG_RE = /^[a-z0-9][a-z0-9-]{0,31}$/;

/** A custom server's address: https, with no credentials, query or fragment. */
function urlProblem(url: string): string | undefined {
  let u: URL;
  try {
    u = new URL(url.trim());
  } catch {
    return "Enter the server's full address, starting with https://.";
  }
  if (u.protocol !== "https:") return "The address must start with https://.";
  if (u.username || u.password) return "Leave the sign-in out of the address. Pick a secret below instead.";
  if (u.search || u.hash) return "Leave out the part after ? or #.";
  return undefined;
}

/** A header template must hold `{secret}` exactly once. */
function templateProblem(template: string): string | undefined {
  const n = template.split("{secret}").length - 1;
  if (n === 0) return "Put {secret} where the key goes.";
  if (n > 1) return "Use {secret} only once.";
  return undefined;
}

/** The connect form, as typed. */
export interface ServerForm {
  catalogKey: string | null;
  displayName: string;
  slug: string;
  url: string;
  auth: McpServer["auth"];
  /** The finished OAuth sign-in to save the server with; "" while there is none, or the saved one stays. */
  flowId: string;
  /** The address the OAuth sign-in is for: signing in at one address says nothing about another. */
  signedInUrl: string;
  secretId: string;
  secretVersion: number | null;
  header: string;
  template: string;
  grantMax: McpGrantMax;
  /** What agents get on a tool no exception covers. */
  defaults: McpDefaultAccess;
  /** A custom server's uploaded logo, as a data URL. A catalog server's logo comes with the console. */
  icon: string | null;
  /** The server may ask the agent's user to fill in a form. */
  forms: boolean;
  /** The server may send the agent's user to a page on one of `linkHosts`. */
  links: boolean;
  /** `example.com` or `*.example.com`, one per line or comma-separated. */
  linkHosts: string;
  /** Serve skills whose files have no digests to check. */
  dynamicSkills: boolean;
}

export type SignInChoice = McpServer["auth"];

/**
 * The ways to sign in to a catalog server, the one to start with first: each user's own account where the server has
 * OAuth. One that takes a key registers no client by itself, so OAuth comes last there: it needs a client ID.
 */
export function signInChoices(
  e: Pick<McpCatalogEntry, "auth" | "oauth" | "oauth_only" | "credential_optional">,
): SignInChoice[] {
  if (e.oauth_only) return ["oauth"];
  if (e.auth === "none") return ["none"];
  const own: SignInChoice[] = ["secret_header", ...(e.credential_optional ? (["none"] as const) : [])];
  return e.oauth ? ["oauth", ...own] : [...own, "oauth"];
}

export const formFromCatalog = (e: McpCatalogEntry | null, taken: readonly string[] = []): ServerForm => ({
  catalogKey: e?.catalog_key ?? null,
  displayName: e?.display_name ?? "",
  slug: e ? slugify(e.catalog_key, taken) : "",
  url: e?.url ?? "",
  auth: e ? signInChoices(e)[0]! : "oauth",
  flowId: "",
  signedInUrl: "",
  secretId: "",
  secretVersion: null,
  header: e?.header ?? "Authorization",
  template: e?.template ?? "Bearer {secret}",
  grantMax: "read",
  defaults: SUGGESTED_DEFAULTS,
  icon: null,
  forms: true,
  links: false,
  linkHosts: "",
  dynamicSkills: false,
});

/** The form for a server from the MCP Registry: a custom server with its address, header and logo filled in. */
export const formFromRegistry = (e: McpRegistryServer, taken: readonly string[] = []): ServerForm => ({
  ...formFromCatalog(null, taken),
  displayName: e.title,
  slug: slugify(e.title, taken),
  url: e.url,
  auth: e.header ? "secret_header" : "oauth",
  header: e.header ?? "Authorization",
  template: !e.header || e.header.toLowerCase() === "authorization" ? "Bearer {secret}" : "{secret}",
  icon: e.icon,
});

/** The form for an address the gateway tried: a custom server with what the try and the MCP Registry found. */
export const formFromProbe = (p: McpProbe, taken: readonly string[] = []): ServerForm => {
  const base = p.registry ? formFromRegistry(p.registry, taken) : formFromCatalog(null, taken);
  return {
    ...base,
    displayName: p.display_name,
    slug: taken.includes(p.slug) ? slugify(p.display_name, taken) : p.slug,
    url: p.url,
    auth: p.sign_in === "none" ? "none" : p.sign_in === "oauth" ? "oauth" : "secret_header",
  };
};

export const formFromServer = (s: McpServer): ServerForm => ({
  catalogKey: s.catalog_key,
  displayName: s.display_name,
  slug: s.slug,
  url: s.url,
  auth: s.auth,
  flowId: "",
  signedInUrl: s.auth === "oauth" ? s.url : "",
  secretId: s.secret_id ?? "",
  secretVersion: s.secret_version,
  header: s.header ?? "Authorization",
  template: s.template ?? "Bearer {secret}",
  grantMax: s.project_grant_max,
  defaults: s.default_access,
  icon: s.icon,
  forms: s.user_input.forms,
  links: s.user_input.links,
  linkHosts: s.user_input.link_domains.join("\n"),
  dynamicSkills: s.user_input.dynamic_skills,
});

/** The form's address has a finished OAuth sign-in. */
export const signedIn = (f: ServerForm) => f.signedInUrl !== "" && f.signedInUrl === f.url.trim();

export type FormField = "displayName" | "slug" | "url" | "signIn" | "secret" | "header" | "template" | "linkHosts";

/** The hosts as typed: trimmed, lower-cased, without blanks or repeats, in order. */
const hostsOf = (text: string): string[] => [
  ...new Set(
    text
      .split(/[\s,]+/)
      .map((h) => h.trim().toLowerCase())
      .filter(Boolean),
  ),
];

const HOST_LABEL = /^(?!xn--)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;

/** `example.com` or `*.example.com`, as the API takes it. */
const validLinkHost = (h: string) => {
  const host = h.startsWith("*.") ? h.slice(2) : h;
  return host.length <= 253 && host.includes(".") && host.split(".").every((l) => HOST_LABEL.test(l));
};

/** What is wrong with the form, by field. A catalog server's address and slug come from the catalog. */
export function formProblems(f: ServerForm, editing = false): Partial<Record<FormField, string>> {
  const out: Partial<Record<FormField, string>> = {};
  if (!f.displayName.trim()) out.displayName = "Give it a name.";
  if (!editing && !SLUG_RE.test(f.slug))
    out.slug = "Lower-case letters, digits and dashes, up to 32, starting with a letter or digit.";
  if (!f.catalogKey) {
    const p = urlProblem(f.url);
    if (p) out.url = p;
  }
  if (f.auth === "oauth" && !signedIn(f)) out.signIn = "Sign in first.";
  if (f.auth === "secret_header") {
    if (!f.secretId) out.secret = "Pick the secret to sign in with.";
    if (!f.header.trim()) out.header = "Name the header.";
    const t = templateProblem(f.template);
    if (t) out.template = t;
  }
  const hosts = hostsOf(f.linkHosts);
  const bad = hosts.find((h) => !validLinkHost(h));
  if (bad) out.linkHosts = `${bad} is not a host name like example.com or *.example.com.`;
  else if (hosts.length > 50) out.linkHosts = "At most 50 hosts.";
  else if (f.links && hosts.length === 0) out.linkHosts = "Name the hosts links may open.";
  return out;
}

const credentialOf = (f: ServerForm): NewMcpServer["credential"] =>
  f.auth === "none"
    ? { auth: "none" }
    : f.auth === "oauth"
      ? { auth: "oauth", flow_id: f.flowId }
      : {
          auth: "secret_header",
          secret_id: f.secretId,
          ...(f.secretVersion ? { secret_version: f.secretVersion } : {}),
          header: f.header.trim(),
          template: f.template,
        };

/** The create body. A catalog server sends its key and no URL. */
export const newServerBody = (f: ServerForm): NewMcpServer => ({
  slug: f.slug,
  display_name: f.displayName.trim(),
  ...(f.catalogKey ? { catalog_key: f.catalogKey } : { url: f.url.trim(), ...(f.icon ? { icon: f.icon } : {}) }),
  credential: credentialOf(f),
  project_grant_max: f.grantMax,
  default_access: f.defaults,
});

/** Only what changed. The credential goes whole, or not at all. */
export function serverPatch(old: McpServer, f: ServerForm): McpServerPatch {
  const p: McpServerPatch = {};
  if (f.displayName.trim() !== old.display_name) p.display_name = f.displayName.trim();
  if (!old.catalog_key && f.url.trim() !== old.url) p.url = f.url.trim();
  if (f.grantMax !== old.project_grant_max) p.project_grant_max = f.grantMax;
  if (!sameDefaults(f.defaults, old.default_access)) p.default_access = f.defaults;
  const was = formFromServer(old);
  const credChanged =
    f.auth !== old.auth ||
    (f.auth === "oauth" && f.flowId !== "") ||
    (f.auth === "secret_header" &&
      (f.secretId !== was.secretId ||
        f.secretVersion !== was.secretVersion ||
        f.header.trim() !== was.header ||
        f.template !== was.template));
  if (credChanged) p.credential = credentialOf(f);
  const hosts = hostsOf(f.linkHosts);
  const was_ = old.user_input;
  if (
    f.forms !== was_.forms ||
    f.links !== was_.links ||
    f.dynamicSkills !== was_.dynamic_skills ||
    hosts.length !== was_.link_domains.length ||
    hosts.some((h) => !was_.link_domains.includes(h))
  )
    p.user_input = { forms: f.forms, links: f.links, link_domains: hosts, dynamic_skills: f.dynamicSkills };
  return p;
}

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

const pad = (n: number) => String(n).padStart(2, "0");
/** A day in the viewer's own time zone, from the browser, as YYYY-MM-DD: what a date field holds. */
export const localDay = (d: Date = new Date()) => `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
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

/** The catalog as the control plane serves it (`mcp_catalog.rs`). */
export const SAMPLE_CATALOG: McpCatalogEntry[] = [
  {
    catalog_key: "microsoft-learn",
    display_name: "Microsoft Learn",
    url: "https://learn.microsoft.com/api/mcp",
    auth: "none",
    header: null,
    template: null,
    docs_url: "https://learn.microsoft.com/en-us/training/support/mcp",
    credential_hint: "No sign-in",
    publisher: "Microsoft",
    summary: "Search and read Microsoft's official documentation and code samples.",
    category: "developer_tools",
    website_url: "https://github.com/microsoftdocs/mcp",
    oauth: false,
    oauth_only: false,
    credential_optional: false,
    popular_rank: 9,
  },
  {
    catalog_key: "drawio",
    display_name: "draw.io",
    url: "https://mcp.draw.io/mcp",
    auth: "none",
    header: null,
    template: null,
    docs_url: "https://github.com/jgraph/drawio-mcp",
    credential_hint: "No sign-in",
    publisher: "draw.io",
    summary: "Turn Mermaid, XML or CSV into editable diagrams.",
    category: "productivity",
    website_url: "https://www.drawio.com",
    oauth: false,
    oauth_only: false,
    credential_optional: false,
    popular_rank: 4,
  },
  {
    catalog_key: "context7",
    display_name: "Context7",
    url: "https://mcp.context7.com/mcp",
    auth: "secret_header",
    header: "Authorization",
    template: "Bearer {secret}",
    docs_url: "https://context7.com/docs/resources/all-clients",
    credential_hint: "A Context7 API key",
    publisher: "Upstash",
    summary: "Current documentation and code examples for libraries.",
    category: "developer_tools",
    website_url: "https://context7.com",
    oauth: true,
    oauth_only: false,
    credential_optional: true,
    popular_rank: 1,
  },
  {
    catalog_key: "github",
    display_name: "GitHub",
    url: "https://api.githubcopilot.com/mcp/",
    auth: "secret_header",
    header: "Authorization",
    template: "Bearer {secret}",
    docs_url:
      "https://docs.github.com/en/copilot/how-tos/provide-context/use-mcp-in-your-ide/set-up-the-github-mcp-server",
    credential_hint: "A GitHub personal access token",
    publisher: "GitHub",
    summary: "Repositories, issues, pull requests and Actions runs.",
    category: "developer_tools",
    website_url: "https://github.com/github/github-mcp-server",
    oauth: false,
    oauth_only: false,
    credential_optional: false,
    popular_rank: 2,
  },
  {
    catalog_key: "gitlab",
    display_name: "GitLab",
    url: "https://gitlab.com/api/v4/mcp",
    auth: "oauth",
    header: null,
    template: null,
    docs_url: "https://docs.gitlab.com/user/gitlab_duo/model_context_protocol/mcp_server/",
    credential_hint: "Signs in with OAuth",
    publisher: "GitLab",
    summary: "Projects, issues, merge requests and pipelines.",
    category: "developer_tools",
    website_url: "https://about.gitlab.com",
    oauth: true,
    oauth_only: true,
    credential_optional: false,
    popular_rank: null,
  },
  {
    catalog_key: "render",
    display_name: "Render",
    url: "https://mcp.render.com/mcp",
    auth: "secret_header",
    header: "Authorization",
    template: "Bearer {secret}",
    docs_url: "https://render.com/docs/mcp-server",
    credential_hint: "A Render API key",
    publisher: "Render",
    summary: "Services, deploys, logs, metrics and Postgres on Render.",
    category: "developer_tools",
    website_url: "https://render.com",
    oauth: false,
    oauth_only: false,
    credential_optional: false,
    popular_rank: null,
  },
  {
    catalog_key: "neon",
    display_name: "Neon",
    url: "https://mcp.neon.tech/mcp",
    auth: "secret_header",
    header: "Authorization",
    template: "Bearer {secret}",
    docs_url: "https://neon.com/docs/ai/neon-mcp-server",
    credential_hint: "A Neon API key",
    publisher: "Neon",
    summary: "Postgres projects, branches, SQL and schema migrations.",
    category: "data_and_analytics",
    website_url: "https://neon.com",
    oauth: true,
    oauth_only: false,
    credential_optional: false,
    popular_rank: 12,
  },
  {
    catalog_key: "posthog",
    display_name: "PostHog",
    url: "https://mcp.posthog.com/mcp",
    auth: "secret_header",
    header: "Authorization",
    template: "Bearer {secret}",
    docs_url: "https://posthog.com/docs/model-context-protocol",
    credential_hint: "A PostHog personal API key (MCP Server preset)",
    publisher: "PostHog",
    summary: "Analytics queries, feature flags, experiments and errors.",
    category: "data_and_analytics",
    website_url: "https://posthog.com",
    oauth: true,
    oauth_only: false,
    credential_optional: false,
    popular_rank: null,
  },
  {
    catalog_key: "supabase",
    display_name: "Supabase",
    url: "https://mcp.supabase.com/mcp",
    auth: "secret_header",
    header: "Authorization",
    template: "Bearer {secret}",
    docs_url: "https://supabase.com/docs/guides/ai-tools/mcp",
    credential_hint: "A Supabase personal access token",
    publisher: "Supabase",
    summary: "Projects, tables, SQL, migrations, logs and Edge Functions.",
    category: "data_and_analytics",
    website_url: "https://supabase.com/mcp",
    oauth: true,
    oauth_only: false,
    credential_optional: false,
    popular_rank: 6,
  },
  {
    catalog_key: "stripe",
    display_name: "Stripe",
    url: "https://mcp.stripe.com",
    auth: "secret_header",
    header: "Authorization",
    template: "Bearer {secret}",
    docs_url: "https://docs.stripe.com/mcp",
    credential_hint: "A Stripe agent API key",
    publisher: "Stripe",
    summary: "Customers, products, payments, invoices and refunds.",
    category: "payments",
    website_url: "https://docs.stripe.com/mcp",
    oauth: true,
    oauth_only: false,
    credential_optional: false,
    popular_rank: 8,
  },
  {
    catalog_key: "atlassian",
    display_name: "Atlassian",
    url: "https://mcp.atlassian.com/v2/mcp",
    auth: "oauth",
    header: null,
    template: null,
    docs_url:
      "https://support.atlassian.com/atlassian-rovo-mcp-server/docs/getting-started-with-the-atlassian-remote-mcp-server/",
    credential_hint: "Signs in with OAuth",
    publisher: "Atlassian",
    summary: "Jira issues and Confluence pages.",
    category: "productivity",
    website_url: "https://www.atlassian.com",
    oauth: true,
    oauth_only: true,
    credential_optional: false,
    popular_rank: 10,
  },
  {
    catalog_key: "figma",
    display_name: "Figma",
    url: "https://mcp.figma.com/mcp",
    auth: "oauth",
    header: null,
    template: null,
    docs_url: "https://github.com/figma/mcp-server-guide",
    credential_hint: "Signs in with OAuth",
    publisher: "Figma",
    summary: "Design context from Figma files: frames, components and variables.",
    category: "productivity",
    website_url: "https://www.figma.com",
    oauth: true,
    oauth_only: true,
    credential_optional: false,
    popular_rank: 7,
  },
  {
    catalog_key: "linear",
    display_name: "Linear",
    url: "https://mcp.linear.app/mcp",
    auth: "secret_header",
    header: "Authorization",
    template: "Bearer {secret}",
    docs_url: "https://linear.app/docs/mcp",
    credential_hint: "A Linear API key",
    publisher: "Linear",
    summary: "Find, create and update issues, projects and documents.",
    category: "productivity",
    website_url: "https://linear.app",
    oauth: true,
    oauth_only: false,
    credential_optional: false,
    popular_rank: null,
  },
  {
    catalog_key: "notion",
    display_name: "Notion",
    url: "https://mcp.notion.com/mcp",
    auth: "oauth",
    header: null,
    template: null,
    docs_url: "https://developers.notion.com/docs/mcp",
    credential_hint: "Signs in with OAuth",
    publisher: "Notion",
    summary: "Search, read and update pages and databases.",
    category: "productivity",
    website_url: "https://www.notion.com",
    oauth: true,
    oauth_only: true,
    credential_optional: false,
    popular_rank: 5,
  },
  {
    catalog_key: "apify",
    display_name: "Apify",
    url: "https://mcp.apify.com/",
    auth: "secret_header",
    header: "Authorization",
    template: "Bearer {secret}",
    docs_url: "https://docs.apify.com/platform/integrations/mcp",
    credential_hint: "An Apify API token",
    publisher: "Apify",
    summary: "Run scrapers and crawlers from Apify Store and read their results.",
    category: "ai_and_automation",
    website_url: "https://mcp.apify.com",
    oauth: true,
    oauth_only: false,
    credential_optional: false,
    popular_rank: 3,
  },
  {
    catalog_key: "huggingface",
    display_name: "Hugging Face",
    url: "https://huggingface.co/mcp",
    auth: "secret_header",
    header: "Authorization",
    template: "Bearer {secret}",
    docs_url: "https://huggingface.co/settings/mcp",
    credential_hint: "A Hugging Face access token",
    publisher: "Hugging Face",
    summary: "Search models, datasets and papers, and run Spaces.",
    category: "ai_and_automation",
    website_url: "https://github.com/huggingface/hf-mcp-server",
    oauth: true,
    oauth_only: false,
    credential_optional: true,
    popular_rank: null,
  },
  {
    catalog_key: "sentry",
    display_name: "Sentry",
    url: "https://mcp.sentry.dev/mcp",
    auth: "oauth",
    header: null,
    template: null,
    docs_url: "https://mcp.sentry.dev/",
    credential_hint: "Signs in with OAuth",
    publisher: "Sentry",
    summary: "Issues, errors, traces and releases.",
    category: "developer_tools",
    website_url: "https://sentry.io",
    oauth: true,
    oauth_only: true,
    credential_optional: false,
    popular_rank: 11,
  },
  {
    catalog_key: "cloudflare",
    display_name: "Cloudflare",
    url: "https://mcp.cloudflare.com/mcp",
    auth: "oauth",
    header: null,
    template: null,
    docs_url: "https://developers.cloudflare.com/agents/model-context-protocol/cloudflare/servers-for-cloudflare/",
    credential_hint: "Signs in with OAuth",
    publisher: "Cloudflare",
    summary: "Workers, DNS, storage and the rest of the Cloudflare API.",
    category: "developer_tools",
    website_url: "https://www.cloudflare.com",
    oauth: true,
    oauth_only: true,
    credential_optional: false,
    popular_rank: null,
  },
  {
    catalog_key: "miro",
    display_name: "Miro",
    url: "https://mcp.miro.com/",
    auth: "oauth",
    header: null,
    template: null,
    docs_url: "https://developers.miro.com/docs/miro-mcp",
    credential_hint: "Signs in with OAuth",
    publisher: "Miro",
    summary: "Read boards and add diagrams, documents and notes to them.",
    category: "productivity",
    website_url: "https://miro.com",
    oauth: true,
    oauth_only: true,
    credential_optional: false,
    popular_rank: null,
  },
  {
    catalog_key: "canva",
    display_name: "Canva",
    url: "https://mcp.canva.com/mcp",
    auth: "oauth",
    header: null,
    template: null,
    docs_url: "https://www.canva.dev/docs/apps/mcp/",
    credential_hint: "Signs in with OAuth",
    publisher: "Canva",
    summary: "Find, create and export designs.",
    category: "productivity",
    website_url: "https://www.canva.com",
    oauth: true,
    oauth_only: true,
    credential_optional: false,
    popular_rank: null,
  },
  {
    catalog_key: "intercom",
    display_name: "Intercom",
    url: "https://mcp.intercom.com/mcp",
    auth: "oauth",
    header: null,
    template: null,
    docs_url: "https://developers.intercom.com/docs/guides/mcp",
    credential_hint: "Signs in with OAuth",
    publisher: "Intercom",
    summary: "Conversations, tickets, contacts and help articles.",
    category: "productivity",
    website_url: "https://www.intercom.com",
    oauth: true,
    oauth_only: true,
    credential_optional: false,
    popular_rank: null,
  },
];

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

const RANK: Record<McpToolRisk, number> = { unreviewed: 0, read: 1, write: 2, destructive: 3 };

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

/**
 * A server's status in the console's words. The API keeps its own codes; the console shows four that say what to do:
 * Connected, Reconnect required (it can't sign in), Needs attention (it fails for another reason) and Disabled (an admin
 * turned it off). A server nobody has checked yet says so.
 */
export const STATUS_LABEL: Record<
  McpServer["status"],
  [label: string, tone: "live" | "warning" | "danger" | undefined]
> = {
  active: ["Connected", "live"],
  needs_sign_in: ["Reconnect required", "warning"],
  failing: ["Needs attention", "danger"],
  paused: ["Disabled", undefined],
  not_checked: ["Not checked", undefined],
};

/** True when someone has to fix the server before agents get its tools again. */
export const needsFix = (s: Pick<McpServer, "status">) => s.status === "needs_sign_in" || s.status === "failing";

/** One thing wrong with a server, and what fixes it: a new credential in Settings, another check, or turning it on. */
export interface ServerIssue {
  id: "secret_deleted" | "sign_in" | "failing" | "disabled";
  text: string;
  fix: "settings" | "check";
  fixLabel: string;
}

/** "Disconnected since Dec 14, 2026, 9:05 AM.", in the viewer's time zone: agents with access kept failing to reach it. */
export const disconnectedSince = (iso: string) => `Disconnected since ${localDateTime(iso)}.`;

/** An API detail as a sentence: capital first letter, full stop. */
const asSentence = (text: string) => {
  const t = text.trim();
  if (!t) return t;
  const s = t.charAt(0).toUpperCase() + t.slice(1);
  return /[.!?]$/.test(s) ? s : `${s}.`;
};

/**
 * What is wrong with a server, each with its fix. Several can hold at once; the status stays one of the four, and the
 * server is Connected again by itself once a fix lands (a new secret or a check that answers).
 */
export function serverIssues(
  s: Pick<McpServer, "status" | "enabled" | "auth" | "secret_id" | "credential_hidden" | "check_problem"> &
    Partial<Pick<McpServer, "disconnected_at">>,
): ServerIssue[] {
  const out: ServerIssue[] = [];
  const lost = s.auth === "secret_header" && !s.credential_hidden && !s.secret_id;
  if (!s.enabled)
    out.push({
      id: "disabled",
      text: "It's turned off, so agents see none of its tools.",
      fix: "settings",
      fixLabel: "Turn on",
    });
  if (lost)
    out.push({
      id: "secret_deleted",
      text: "The secret it signed in with was deleted, so agents get none of its tools.",
      fix: "settings",
      fixLabel: "Pick a secret",
    });
  else if (s.enabled && s.status === "needs_sign_in")
    out.push({
      id: "sign_in",
      text: s.check_problem ? asSentence(s.check_problem) : "It refused Locksmith's sign-in.",
      fix: "settings",
      fixLabel: "Reconnect",
    });
  if (s.enabled && s.status === "failing")
    out.push({
      id: "failing",
      text: `${s.disconnected_at ? `${disconnectedSince(s.disconnected_at)} ` : ""}${
        s.check_problem ? asSentence(s.check_problem) : "The last check didn't get an answer."
      }`,
      fix: "check",
      fixLabel: "Check again",
    });
  return out;
}
