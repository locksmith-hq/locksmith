// The gateway's request log on real data: the audit ledger's relay events, which Bindings counts per binding. Pure,
// so the shapes are tested without a control plane.
import type { AuditEvent } from "@locksmith/control-plane-client";
import type { Req } from "./gateway-data";

/** Relay events and whether each one let the call through. Other kinds are not requests to a host. */
const ALLOWED_KINDS = new Set(["relay.outcome", "git.fetch", "git.push", "db.session.opened"]);
const BLOCKED_KINDS = new Set(["relay.denied", "git.denied", "db.session.denied"]);
/** Outcomes of a `relay.outcome` that are a policy refusal: the attempt was closed and nothing was sent. */
const REFUSED_OUTCOMES = new Set(["no_grant", "grants_unavailable", "denied", "denied_address"]);

/** An attribute's value: the ledger tags each one with its type, e.g. `{"host": {"host": "api.example.com"}}`. */
export function attrValue(e: Pick<AuditEvent, "attrs">, key: string): string | number | undefined {
  const v = (e.attrs as Record<string, unknown>)[key];
  if (v === null || v === undefined) return undefined;
  if (typeof v === "string" || typeof v === "number") return v;
  if (typeof v === "object") {
    const inner = Object.values(v as Record<string, unknown>);
    if (inner.length === 1 && (typeof inner[0] === "string" || typeof inner[0] === "number")) return inner[0];
  }
  return undefined;
}

/**
 * The request log from audit events (any order), newest first. A refused call's host is not in the ledger (the
 * gateway records a host only once it matched the binding), so a blocked request may have an empty host.
 */
export function requestsFrom(
  events: readonly AuditEvent[],
  agentName: (id: string) => string,
  secretName: (id: string) => string,
): Req[] {
  const out: Req[] = [];
  for (const e of events) {
    const allowed = ALLOWED_KINDS.has(e.kind) && e.outcome === "ok";
    const blocked = BLOCKED_KINDS.has(e.kind) || (e.kind === "relay.outcome" && REFUSED_OUTCOMES.has(e.outcome));
    if (!allowed && !blocked) continue;
    const host = attrValue(e, "host");
    const agent = e.actor.startsWith("agent:") ? agentName(e.actor.slice(6)) : e.actor;
    const target = e.target ?? "";
    out.push({
      id: e.id,
      host: typeof host === "string" ? host : "",
      agent,
      name: target.startsWith("secret:") ? secretName(target.slice(7)) : target,
      at: Math.floor(Date.parse(e.at) / 1000),
      result: allowed ? "Allowed" : "Blocked",
    });
  }
  return out.sort((a, b) => b.at - a.at);
}
