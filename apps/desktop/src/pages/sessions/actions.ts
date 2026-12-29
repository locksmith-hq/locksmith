// What an agent did in a session, from the audit events the gateway tagged with the session's id. The audit log holds
// identifiers only (codes, a host, numbers, ids), never a value, a header, a body or a path, so nothing here can show one.
import type { components } from "@locksmith/sdk";

type AuditEvent = components["schemas"]["AuditEvent"];

export interface Action {
  id: string;
  at: string;
  /** What it was, from the first word of its code: `git` for `git.push`. */
  area: string;
  title: string;
  result: string;
  /** The name of the secret it used, when the user may see it. */
  secret?: string;
  tone?: "warning" | "danger";
}

/** An attribute's value: `{"host": {"host": "api.example.com"}}` is `api.example.com`. */
function attr(e: AuditEvent, key: string): string | undefined {
  const v = (e.attrs as Record<string, unknown>)[key];
  const inner = v && typeof v === "object" ? Object.values(v)[0] : v;
  return typeof inner === "string" || typeof inner === "number" ? String(inner) : undefined;
}

/** `no_grant` is `No grant`. */
function words(code: string) {
  const s = code.replace(/[._]/g, " ");
  return s.charAt(0).toUpperCase() + s.slice(1);
}

function title(e: AuditEvent): string {
  const host = attr(e, "host");
  const tool = attr(e, "tool") ?? "tool";
  const [area, what] = e.kind.split(".");
  switch (area) {
    case "relay":
      return `${attr(e, "method")?.toUpperCase() ?? "Request to"} ${host ?? "a service"}`;
    case "git":
      return `Git ${what === "denied" ? "request" : what}${host ? ` on ${host}` : ""}`;
    case "aws":
      return `AWS credentials${attr(e, "region") ? ` in ${attr(e, "region")}` : ""}`;
    case "gcp":
      return "Google Cloud credentials";
    case "db":
      return `Postgres session${e.kind.endsWith("closed") ? " closed" : ""}${host ? ` on ${host}` : ""}`;
    case "mcp":
      return `${tool.replace(/^skill\./, "")}${attr(e, "upstream") ? ` on ${attr(e, "upstream")}` : ""}`;
    default:
      return words(e.kind);
  }
}

/** A held call: MCP events say `decision: hold`, the others are denied because an approval is required. */
const held = (e: AuditEvent) => attr(e, "decision") === "hold" || attr(e, "reason") === "approval_required";

function result(e: AuditEvent): string {
  const status = attr(e, "status");
  if (e.outcome === "pending") return "No answer yet";
  if (e.outcome === "ok") return status ? `Answered ${status}` : "Allowed";
  const reason = attr(e, "reason");
  if (held(e)) return "Waits for approval";
  return `${words(e.outcome)}${status ? ` (${status})` : ""}${reason && reason !== e.outcome ? `: ${words(reason)}` : ""}`;
}

/** The events as the user reads them, newest first: a call and its answer are one line. */
export function actionsOf(events: readonly AuditEvent[], secrets: ReadonlyMap<string, string>): Action[] {
  const answered = new Set(events.map((e) => attr(e, "attempt_id")));
  return events
    .filter((e) => !answered.has(e.id))
    .map((e) => {
      const secret = e.target?.startsWith("secret:") ? secrets.get(e.target.slice("secret:".length)) : undefined;
      const waits = e.outcome === "pending" || held(e);
      const tone = e.outcome === "ok" ? undefined : waits ? ("warning" as const) : ("danger" as const);
      return {
        id: e.id,
        at: e.at,
        area: e.kind.split(".")[0]!,
        title: title(e),
        result: result(e),
        ...(secret && { secret }),
        ...(tone && { tone }),
      };
    });
}
