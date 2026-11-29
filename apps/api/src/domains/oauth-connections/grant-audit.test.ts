import { ServiceUnavailableException } from "@nestjs/common";
import { describe, expect, it } from "vitest";
import type { AdminAuditEvent, AuditSink } from "../../audit/audit-sink.js";
import { LedgerGrantAudit } from "./grant-audit.js";

const base = {
  orgId: "11111111-1111-4111-8111-111111111111",
  userId: "22222222-2222-4222-8222-222222222222",
  grantId: "33333333-3333-4333-8333-333333333333",
  connectionId: "44444444-4444-4444-8444-444444444444",
  agentId: "55555555-5555-4555-8555-555555555555",
  provider: "slack",
};

function recordingSink(fail = false): AuditSink & { events: AdminAuditEvent[] } {
  const events: AdminAuditEvent[] = [];
  return {
    events,
    async append() {
      throw new Error("not an auth event");
    },
    async appendAdmin(e) {
      if (fail) throw new ServiceUnavailableException();
      events.push(e);
    },
  };
}

describe("LedgerGrantAudit", () => {
  it("appends the control plane's oauth grant events: user actor, grant target, expires_at on created only", async () => {
    const sink = recordingSink();
    const audit = new LedgerGrantAudit(sink);
    await audit.append({ ...base, kind: "created", expiresAt: 1_900_000_000 });
    await audit.append({ ...base, kind: "revoked", expiresAt: 1_900_000_000 });
    expect(sink.events).toEqual([
      {
        kind: "oauth.grant_created",
        orgId: base.orgId,
        actor: { type: "user", id: base.userId },
        target: { type: "grant", id: base.grantId },
        attrs: {
          connection_id: base.connectionId,
          agent_id: base.agentId,
          provider: "slack",
          expires_at: 1_900_000_000,
        },
      },
      {
        kind: "oauth.grant_revoked",
        orgId: base.orgId,
        actor: { type: "user", id: base.userId },
        target: { type: "grant", id: base.grantId },
        attrs: { connection_id: base.connectionId, agent_id: base.agentId, provider: "slack" },
      },
    ]);
  });

  it("omits expires_at when the grant does not expire, and fails when the sink does", async () => {
    const sink = recordingSink();
    await new LedgerGrantAudit(sink).append({ ...base, kind: "created" });
    expect(Object.keys(sink.events[0]!.attrs)).not.toContain("expires_at");
    await expect(new LedgerGrantAudit(recordingSink(true)).append({ ...base, kind: "revoked" })).rejects.toThrow(
      ServiceUnavailableException,
    );
  });
});
