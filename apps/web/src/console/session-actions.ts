// What an agent did in one session, from the ledger events the gateway tagged with the session's id. The ledger holds
// identifiers only (codes, a host, numbers, ids), never a value, a header, a body, a path or a query string, so nothing
// here can show one: a request reads as its method and host, a Git call as fetch or push, an AWS call as its region, an
// MCP call as its tool name.
import type { AuditEvent, AuditFilter } from "@locksmith/control-plane-client";
import { callReason } from "./pages/mcp-access-data";

/** One gateway event of a session, with its attributes untagged. */
export interface Action {
  id: string;
  /** Unix seconds. */
  at: number;
  /** The ledger code, e.g. `relay.outcome`. */
  kind: string;
  outcome: string;
  /** The ledger reference of the secret it used (`secret:<id>`), when it used one. */
  secret?: string;
  method?: string;
  host?: string;
  port?: number;
  status?: number;
  tool?: string;
  upstream?: string;
  decision?: string;
  reason?: string;
  /** On an answered question: `accept`, `decline` or `cancel`. */
  action?: string;
  region?: string;
  durationSecs?: number;
  durationMs?: number;
  bytesIn?: number;
  bytesOut?: number;
  /** On an outcome: the id of the attempt it closes. */
  attemptId?: string;
  /** A short-lived credential's expiry, Unix seconds. */
  expiresAt?: number;
  /** The attributes as stored (tagged). */
  attrs: Record<string, unknown>;
}

/** An attribute's value: `{"host": {"host": "api.example.com"}}` → `api.example.com`. */
function plain(attrs: Record<string, unknown>, key: string): string | number | undefined {
  const v = attrs[key];
  if (typeof v === "string" || typeof v === "number") return v;
  if (v && typeof v === "object") {
    const inner = Object.values(v as Record<string, unknown>)[0];
    if (typeof inner === "string" || typeof inner === "number") return inner;
  }
  return undefined;
}

const str = (attrs: Record<string, unknown>, key: string) => {
  const v = plain(attrs, key);
  return v === undefined ? undefined : String(v);
};
const num = (attrs: Record<string, unknown>, key: string) => {
  const v = plain(attrs, key);
  return typeof v === "number" ? v : undefined;
};

export function toAction(e: AuditEvent): Action {
  const attrs = (e.attrs ?? {}) as Record<string, unknown>;
  const a: Action = {
    id: e.id,
    at: Math.floor(Date.parse(e.at) / 1000),
    kind: e.kind,
    outcome: e.outcome,
    attrs,
  };
  if (e.target?.startsWith("secret:")) a.secret = e.target;
  const set = <K extends keyof Action>(k: K, v: Action[K] | undefined) => {
    if (v !== undefined) a[k] = v;
  };
  set("method", str(attrs, "method")?.toUpperCase());
  set("host", str(attrs, "host"));
  set("port", num(attrs, "port"));
  set("status", num(attrs, "status"));
  set("tool", str(attrs, "tool"));
  set("upstream", str(attrs, "upstream"));
  set("decision", str(attrs, "decision"));
  set("reason", str(attrs, "reason"));
  set("action", str(attrs, "action"));
  set("region", str(attrs, "region"));
  set("durationSecs", num(attrs, "duration_secs"));
  set("durationMs", num(attrs, "duration_ms"));
  set("bytesIn", num(attrs, "bytes_in"));
  set("bytesOut", num(attrs, "bytes_out"));
  set("attemptId", str(attrs, "attempt_id"));
  set("expiresAt", num(attrs, "expires_at"));
  return a;
}

/** The Type filter of the session page: a group of ledger codes each. */
export const ACTION_TYPES: [label: string, kinds: string[]][] = [
  ["HTTP requests", ["relay.*"]],
  ["Git", ["git.*"]],
  ["AWS credentials", ["aws.*"]],
  ["Google Cloud credentials", ["gcp.*"]],
  ["SSH", ["ssh.*"]],
  ["Postgres", ["db.*"]],
  ["MCP tools", ["mcp.*"]],
  ["Short-lived credentials", ["credential.*"]],
  ["Refusals while paused", ["agent.refused"]],
];

export const ACTION_RESULTS: [label: string, result: "ok" | "failed" | "pending"][] = [
  ["Allowed", "ok"],
  ["Refused or failed", "failed"],
  ["In progress", "pending"],
];

/** The server filter for the picked types and results (the session itself is added by the caller). */
export function actionFilterOf(types: readonly string[], results: readonly string[]): AuditFilter {
  const out: AuditFilter = {};
  const kinds = ACTION_TYPES.filter(([t]) => types.includes(t)).flatMap(([, k]) => k);
  if (kinds.length) out.kind = kinds;
  const rs = ACTION_RESULTS.filter(([r]) => results.includes(r)).map(([, v]) => v);
  if (rs.length) out.result = rs;
  return out;
}

/**
 * The actions as a person reads them: an attempt whose outcome is also listed is folded into it (one line per call),
 * newest first as the ledger returns them.
 */
export function foldAttempts(actions: readonly Action[]): Action[] {
  const closed = new Set(actions.map((a) => a.attemptId).filter((x): x is string => !!x));
  return actions.filter((a) => !closed.has(a.id));
}

/** `no_grant` → `No grant`. */
export const shownCode = (code: string) => {
  const s = code.replace(/[._]/g, " ");
  return s.charAt(0).toUpperCase() + s.slice(1);
};

const hostPort = (a: Action) => (a.host ? `${a.host}${a.port ? `:${a.port}` : ""}` : null);

/** What the action was, in a few words: the call, not its result. */
export function titleOf(a: Action): string {
  const where = hostPort(a);
  switch (a.kind) {
    case "relay.attempt":
    case "relay.outcome":
    case "relay.denied":
      return [a.method ?? "Request", where ?? "to an upstream"].join(" ");
    case "git.fetch":
      return `Git fetch${where ? ` from ${where}` : ""}`;
    case "git.push":
      return `Git push${where ? ` to ${where}` : ""}`;
    case "git.denied":
      return `Git ${a.method === "POST" ? "push or fetch" : "request"}${where ? ` to ${where}` : ""}`;
    case "aws.credentials.issued":
    case "aws.credentials.denied":
      return `AWS credentials${a.region ? ` in ${a.region}` : ""}`;
    case "gcp.credentials.issued":
    case "gcp.credentials.denied":
      return "Google Cloud credentials";
    case "ssh.login.signed":
    case "ssh.login.denied":
      return `SSH login${where ? ` to ${where}` : ""}`;
    case "db.session.opened":
    case "db.session.denied":
      return `Postgres session${where ? ` to ${where}` : ""}`;
    case "db.session.closed":
      return `Postgres session closed${where ? ` (${where})` : ""}`;
    case "mcp.call":
      return `MCP tool ${a.tool ?? "unknown"}`;
    case "mcp.upstream_call":
    case "mcp.upstream_outcome":
      return `${a.upstream ?? "Upstream"} MCP tool ${a.tool ?? "unknown"}`;
    case "mcp.input_required":
      return `${a.upstream ?? "Upstream"} MCP tool ${a.tool ?? "unknown"} asked the user`;
    case "mcp.input_answered":
      return `User answered ${a.upstream ?? "upstream"} MCP tool ${a.tool ?? "unknown"}`;
    case "mcp.skill_load":
      return `${a.upstream ?? "Upstream"} MCP skill ${(a.tool ?? "unknown").replace(/^skill\./, "")}`;
    case "mcp.skill_file_read":
      return `${a.upstream ?? "Upstream"} MCP skill ${(a.tool ?? "unknown").replace(/^skill\./, "")} file`;
    case "credential.issued":
      return "Short-lived credential issued";
    case "agent.refused":
      return "Request refused";
    default:
      return shownCode(a.kind);
  }
}

/** A reason sentence as the tail of a result: "The server has no such tool." → "the server has no such tool". */
const clause = (sentence: string) => sentence.charAt(0).toLowerCase() + sentence.slice(1).replace(/\.$/, "");

/** How it ended, in words. */
export function resultOf(a: Action): string {
  // An MCP upstream refusal or failure: the rules' decision is in the reason, said once in words.
  if (a.kind === "mcp.upstream_call" && a.outcome === "denied") {
    if (a.decision === "hold") return "Held, not run: the tool changed since its review, or a rule asks for approval";
    return a.reason ? `Refused: ${clause(callReason(a.reason))}` : "Refused";
  }
  if ((a.kind === "mcp.skill_load" || a.kind === "mcp.skill_file_read") && a.outcome !== "ok") {
    const why = a.reason ? `: ${clause(callReason(a.reason))}` : "";
    return a.outcome === "error" ? `Failed${why}` : `Refused${why}`;
  }
  if ((a.kind === "mcp.input_required" || a.kind === "mcp.input_answered") && a.outcome === "denied")
    return a.reason ? `Refused: ${clause(callReason(a.reason))}` : "Refused";
  if (a.kind === "mcp.input_required" && a.outcome === "ok") return "Question passed to the user";
  if (a.kind === "mcp.input_answered" && a.outcome === "ok")
    return a.action === "accept" ? "Answered" : a.action === "decline" ? "Declined" : "Cancelled";
  if (a.kind === "mcp.upstream_outcome" && a.outcome === "error")
    return a.reason ? `Failed: ${clause(callReason(a.reason))}` : "Failed";
  if (a.kind === "relay.attempt" || a.kind === "mcp.upstream_call") {
    if (a.outcome === "pending") return "Sent, no answer recorded";
  }
  if (a.outcome === "pending") return "In progress";
  if (a.outcome === "ok") {
    if (a.status !== undefined) return `Answered ${a.status}`;
    if (a.kind === "db.session.closed" && a.reason) return shownCode(a.reason);
    if (a.kind === "mcp.upstream_outcome" || a.kind === "mcp.call") return "Answered";
    return "Allowed";
  }
  const why = a.reason && a.reason !== a.outcome ? `: ${shownCode(a.reason)}` : "";
  const status = a.status !== undefined ? ` (${a.status})` : "";
  return `${shownCode(a.outcome)}${status}${why}`;
}

/**
 * How it ended, for the icon. The ledger's `ok` says that Locksmith let it through: the service can still have answered
 * with an error, a database session can have been cut, and the user can have declined.
 */
export function endOf(a: Action): "done" | "neutral" | "waiting" | "failed" {
  if (a.outcome === "pending" || (a.kind === "mcp.upstream_call" && a.decision === "hold")) return "waiting";
  if (a.outcome !== "ok" || (a.status ?? 0) >= 400) return "failed";
  if (a.kind === "db.session.closed") return a.reason === "error" || a.reason === "revoked" ? "failed" : "neutral";
  if (a.kind === "mcp.input_answered" && a.action !== "accept") return "neutral";
  return "done";
}

/** The lamp of the action on the timeline: red for what Locksmith refused, amber for what it let through and then failed. */
export function toneOf(a: Action): "warning" | "danger" | undefined {
  const end = endOf(a);
  if (end === "waiting") return "warning";
  return end === "failed" ? (a.outcome === "ok" ? "warning" : "danger") : undefined;
}

export const kb = (n: number) =>
  n < 1024 ? `${n} B` : n < 1024 * 1024 ? `${(n / 1024).toFixed(1)} KB` : `${(n / 1048576).toFixed(1)} MB`;

/** Numbers worth a glance: how long a database session lasted and what it moved, how long a credential lives. */
export function extraOf(a: Action): string[] {
  const out: string[] = [];
  if (a.durationMs !== undefined) out.push(`${Math.max(1, Math.round(a.durationMs / 1000))} s`);
  if (a.bytesIn !== undefined && a.bytesOut !== undefined) out.push(`${kb(a.bytesIn)} in, ${kb(a.bytesOut)} out`);
  if (a.durationSecs !== undefined) out.push(`valid ${Math.round(a.durationSecs / 60)} min`);
  // An MCP upstream call's decision is already in its result.
  if (a.decision && a.decision !== "allow" && !a.kind.startsWith("mcp.upstream_")) out.push(`policy: ${a.decision}`);
  return out;
}

/** Where a sample secret is sent, by its name: the host a relay call reaches, or a Git or Postgres use. */
const SAMPLE_USE: Record<string, { kind: string; host?: string; methods?: string[] }> = {
  STRIPE_SECRET_KEY: { kind: "relay.outcome", host: "api.stripe.com", methods: ["GET", "POST", "GET"] },
  OPENAI_API_KEY: { kind: "relay.outcome", host: "api.openai.com", methods: ["POST"] },
  GITHUB_DEPLOY_TOKEN: { kind: "git.fetch", host: "github.com" },
  DATABASE_URL: { kind: "db.session.opened" },
};

/**
 * What a sample session did, made up from the session itself (its secrets, its use, its first and last call), so the
 * session page shows its timeline without a workspace. Newest first, as the ledger answers. Labelled as sample data
 * by the page.
 */
export function sampleActions(
  s: {
    id: string;
    secrets: string[];
    started: number;
    lastSeen: number;
    calls?: number;
    kind?: string;
  },
  secretRef: (name: string) => string | undefined,
): Action[] {
  const end = s.lastSeen;
  const count = Math.max(2, Math.min(s.calls ?? 6, 10));
  const step = Math.max(1, Math.floor((end - s.started) / (count - 1)));
  const out: Action[] = [];
  for (let i = 0; i < count; i++) {
    const at = end - i * step;
    const base = { id: `${s.id}_${i}`, at, attrs: {} };
    if (s.kind === "mcp" && i % 3 === 2) {
      out.push({ ...base, kind: "mcp.call", outcome: "ok", tool: i % 2 ? "list_keys" : "start_session" });
      continue;
    }
    const name = s.secrets[i % Math.max(1, s.secrets.length)];
    const use = (name ? SAMPLE_USE[name] : undefined) ?? { kind: "relay.outcome", methods: ["GET"] };
    const secret = name ? secretRef(name) : undefined;
    const method = use.methods?.[i % use.methods.length];
    out.push({
      ...base,
      kind: use.kind,
      outcome: "ok",
      ...(secret ? { secret } : {}),
      ...(use.host ? { host: use.host } : {}),
      ...(method ? { method } : {}),
      ...(use.kind === "relay.outcome" ? { status: method === "POST" ? 201 : 200 } : {}),
      ...(use.kind === "db.session.opened" ? { durationMs: 4200 + i * 300 } : {}),
    });
  }
  return out;
}

/** The server's filter, applied to sample actions: kinds by their glob (`relay.*`), results as the API groups them. */
export function filterSample(actions: readonly Action[], filter: AuditFilter): Action[] {
  const kinds = filter.kind ?? [];
  const results = (filter.result ?? []) as string[];
  const kindOk = (k: string) =>
    !kinds.length || kinds.some((g) => (g.endsWith(".*") ? k.startsWith(g.slice(0, -1)) : k === g));
  const resultOf = (a: Action) => (a.outcome === "ok" ? "ok" : a.outcome === "pending" ? "pending" : "failed");
  return actions.filter((a) => kindOk(a.kind) && (!results.length || results.includes(resultOf(a))));
}
