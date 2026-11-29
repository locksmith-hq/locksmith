import { Inject, Injectable } from "@nestjs/common";
import { AUDIT_SINK, type AuditSink } from "../../audit/audit-sink.js";

/** Appends `oauth.grant_created` / `oauth.grant_revoked` to the org ledger through the Rust core (C1-1). */
export type GrantAuditInput = {
  orgId: string;
  kind: "created" | "revoked";
  userId: string;
  grantId: string;
  connectionId: string;
  agentId: string;
  provider: string;
  /** Unix seconds; `created` only. */
  expiresAt?: number | undefined;
};

export abstract class GrantAudit {
  /** Resolves once the event is durably appended; throws otherwise (static message only). */
  abstract append(e: GrantAuditInput): Promise<void>;
}

export const GRANT_AUDIT = Symbol("GRANT_AUDIT");

/**
 * Through the API's audit sink (the Rust core's `POST /v1/audit/events`, fail closed): the same event
 * as the control plane's `audit::oauth_grant_created` / `oauth_grant_revoked`. The user is the actor,
 * the grant the target; ids, the provider id and the expiry only, never a token, code or secret.
 */
@Injectable()
export class LedgerGrantAudit extends GrantAudit {
  constructor(@Inject(AUDIT_SINK) private readonly sink: AuditSink) {
    super();
  }

  async append(e: GrantAuditInput): Promise<void> {
    await this.sink.appendAdmin({
      kind: e.kind === "created" ? "oauth.grant_created" : "oauth.grant_revoked",
      orgId: e.orgId,
      actor: { type: "user", id: e.userId },
      target: { type: "grant", id: e.grantId },
      attrs: {
        connection_id: e.connectionId,
        agent_id: e.agentId,
        provider: e.provider,
        ...(e.kind === "created" && e.expiresAt !== undefined ? { expires_at: e.expiresAt } : {}),
      },
    });
  }
}
