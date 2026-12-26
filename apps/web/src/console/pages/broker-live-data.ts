// Database sessions from the audit ledger. Pure, so the shapes are tested without a control plane.
//
// The gateway writes `db.session.opened` before it connects, `db.session.closed` when the session ends (it names the
// opened event in `attempt_id`) and `db.session.denied` when it refuses one. The ledger holds no query text.
import type { AuditEvent } from "@locksmith/control-plane-client";
import { shownCode, toAction } from "../session-actions";

export type DbStatus = "open" | "ended" | "refused";

export interface DbSession {
  /** The opened event's id when it is known, so a session keeps its row when it ends. */
  id: string;
  /** `agent:<id>` */
  agent: string;
  /** The database's secret, `secret:<id>`. */
  secret: string;
  address: string;
  /** Unix seconds. */
  started: number;
  /** Seconds; absent while it is open, and when its end was never recorded. */
  lasted?: number;
  status: DbStatus;
  /** How it ended, or why it was refused. */
  how: string;
  /** Bytes the agent sent and the database answered. */
  sent?: number;
  received?: number;
  /** The agent's session, which ending this one revokes. */
  agentSession?: string;
}

const ENDED: Record<string, string> = {
  client_closed: "Finished",
  upstream_closed: "Closed by the database",
  revoked: "Stopped: ended by a user, or access removed",
  expired: "The agent's session expired",
  error: "Ended by an error",
};
const REFUSED: Record<string, string> = {
  no_grant: "The agent has no access",
  grants_unavailable: "The agent's access could not be checked",
  denied_address: "The address is not allowed",
  upstream_unreachable: "The database could not be reached",
  material_error: "The password could not be read",
  decrypt_failed: "The password could not be read",
};

/**
 * The sessions in the events read so far (any order), newest first. A session is open while no end is recorded and the
 * agent's own session still is (`liveSessions`): a gateway that stopped mid-session never writes the end.
 */
export function databaseSessions(events: readonly AuditEvent[], liveSessions: ReadonlySet<string>): DbSession[] {
  const all = events.map((e) => ({ a: toAction(e), agent: e.actor, session: sessionOf(e) }));
  const closed = new Set(all.filter((x) => x.a.kind === "db.session.closed").map((x) => x.a.attemptId));
  const out: DbSession[] = [];
  for (const { a, agent, session } of all) {
    const row = {
      agent,
      secret: a.secret ?? "",
      address: a.host ? `${a.host}${a.port ? `:${a.port}` : ""}` : "",
      ...(session ? { agentSession: session } : {}),
    };
    if (a.kind === "db.session.closed") {
      const lasted = Math.round((a.durationMs ?? 0) / 1000);
      out.push({
        ...row,
        id: a.attemptId ?? a.id,
        started: a.at - lasted,
        lasted,
        status: "ended",
        how: ENDED[a.reason ?? ""] ?? shownCode(a.reason ?? "ended"),
        ...(a.bytesIn === undefined ? {} : { sent: a.bytesIn }),
        ...(a.bytesOut === undefined ? {} : { received: a.bytesOut }),
      });
    } else if (a.kind === "db.session.denied") {
      out.push({
        ...row,
        id: a.id,
        started: a.at,
        status: "refused",
        how: REFUSED[a.outcome] ?? shownCode(a.outcome),
      });
    } else if (a.kind === "db.session.opened" && !closed.has(a.id)) {
      const open = !!session && liveSessions.has(session);
      out.push({
        ...row,
        id: a.id,
        started: a.at,
        status: open ? "open" : "ended",
        how: open ? "" : "End not recorded",
      });
    }
  }
  return out.sort((x, y) => Number(y.status === "open") - Number(x.status === "open") || y.started - x.started);
}

function sessionOf(e: AuditEvent): string | undefined {
  const v = (e.attrs as Record<string, unknown> | undefined)?.["session_id"];
  const id = v && typeof v === "object" ? (v as { id?: unknown }).id : v;
  return typeof id === "string" && id !== "unknown" ? id : undefined;
}

/** Both lists' events, each once. */
export function mergeEvents(a: readonly AuditEvent[], b: readonly AuditEvent[]): AuditEvent[] {
  return [...new Map([...a, ...b].map((e) => [e.seq, e])).values()];
}
