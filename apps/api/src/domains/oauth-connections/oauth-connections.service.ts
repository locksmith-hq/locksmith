import { Inject, Injectable } from "@nestjs/common";
import { ProblemException } from "../../platform/problem.js";
import { GRANT_AUDIT, type GrantAudit } from "./grant-audit.js";
import { TenantService } from "../../tenant/tenant.service.js";
import type { z } from "zod";
import type { connectionSummary, grantSummary, newGrant, providerSummary } from "./schemas.js";

type Provider = z.infer<typeof providerSummary>;
type Connection = z.infer<typeof connectionSummary>;
type Grant = z.infer<typeof grantSummary>;
type NewGrant = z.infer<typeof newGrant>;

const iso = (d: Date | null): string | undefined => (d ? d.toISOString() : undefined);

/**
 * Read side of the OAuth connections. Only the provider and connection tables are queried:
 * the token store is the gateway's alone and `locksmith_app` has no grant on it.
 */
@Injectable()
export class OauthConnectionsService {
  constructor(
    @Inject(TenantService) private readonly tenant: TenantService,
    @Inject(GRANT_AUDIT) private readonly audit: GrantAudit,
  ) {}

  providers(orgId: string): Promise<Provider[]> {
    return this.tenant.run(orgId, async (tx) => {
      const rows = await tx
        .selectFrom("oauth_providers")
        .select(["provider", "name", "scopes", "revoke_supported"])
        .orderBy("provider")
        .execute();
      return rows.map((r) => ({ ...r, scopes: [...r.scopes] }));
    });
  }

  /** The caller's own connections; a flow that is still `pending_confirm` is not a connection yet. */
  connections(orgId: string, userId: string): Promise<Connection[]> {
    return this.tenant.run(orgId, async (tx) => {
      const rows = await tx
        .selectFrom("oauth_connections")
        .select([
          "id",
          "provider",
          "account_login",
          "account_id",
          "scopes",
          "status",
          "connected_at",
          "expires_at",
          "last_refreshed_at",
          "last_error_code",
        ])
        .where("user_id", "=", userId)
        .where("status", "<>", "pending_confirm")
        .orderBy("connected_at", "desc")
        .orderBy("id")
        .execute();
      return rows.map((r) => {
        const expires = iso(r.expires_at);
        const refreshed = iso(r.last_refreshed_at);
        return {
          id: r.id,
          provider: r.provider,
          account_login: r.account_login,
          account_id: r.account_id,
          scopes: [...r.scopes],
          status: r.status as Connection["status"],
          connected_at: r.connected_at.toISOString(),
          ...(expires ? { expires_at: expires } : {}),
          ...(refreshed ? { last_refreshed_at: refreshed } : {}),
          ...(r.last_error_code ? { last_error_code: r.last_error_code } : {}),
        };
      });
    });
  }

  /** Grants on the caller's own connections. */
  grants(orgId: string, userId: string): Promise<Grant[]> {
    return this.tenant.run(orgId, async (tx) => {
      const rows = await tx
        .selectFrom("oauth_connection_grants as g")
        .innerJoin("oauth_connections as c", (j) =>
          j.onRef("c.id", "=", "g.connection_id").onRef("c.org_id", "=", "g.org_id"),
        )
        .select(["g.id", "g.agent_id", "g.connection_id", "c.provider", "g.created_at", "g.expires_at"])
        .where("c.user_id", "=", userId)
        .orderBy("g.created_at", "desc")
        .orderBy("g.id")
        .execute();
      return rows.map((r) => toGrant(r));
    });
  }

  /**
   * Fail closed (C1-1): the row first, then the ledger event; when the append fails the row is deleted
   * and the call is a 503, so a grant never exists without its ledger entry.
   */
  async createGrant(orgId: string, userId: string, input: NewGrant): Promise<Grant> {
    const expires = input.expires_at ? new Date(input.expires_at) : null;
    if (expires && expires.getTime() <= Date.now()) throw new ProblemException("validation");
    const grant = await this.tenant.run(orgId, async (tx) => {
      const conn = await tx
        .selectFrom("oauth_connections")
        .select(["id", "provider", "status"])
        .where("id", "=", input.connection_id)
        .where("user_id", "=", userId)
        .where("status", "in", ["connected", "refresh_failed"])
        .executeTakeFirst();
      if (!conn) throw new ProblemException("not-found");
      const agent = await tx.selectFrom("agents").select("id").where("id", "=", input.agent_id).executeTakeFirst();
      if (!agent) throw new ProblemException("not-found");
      const dup = await tx
        .selectFrom("oauth_connection_grants")
        .select("id")
        .where("agent_id", "=", input.agent_id)
        .where("connection_id", "=", input.connection_id)
        .executeTakeFirst();
      if (dup) throw new ProblemException("conflict");
      const row = await tx
        .insertInto("oauth_connection_grants")
        .values({
          org_id: orgId,
          agent_id: input.agent_id,
          connection_id: input.connection_id,
          expires_at: expires,
          created_by: userId,
        })
        .returning(["id", "agent_id", "connection_id", "created_at", "expires_at"])
        .executeTakeFirstOrThrow();
      return toGrant({ ...row, provider: conn.provider });
    });
    try {
      await this.audit.append({
        orgId,
        kind: "created",
        userId,
        grantId: grant.id,
        connectionId: grant.connection_id,
        agentId: grant.agent_id,
        provider: grant.provider,
        expiresAt: expires ? Math.floor(expires.getTime() / 1000) : undefined,
      });
    } catch {
      await this.tenant.run(orgId, (tx) =>
        tx.deleteFrom("oauth_connection_grants").where("id", "=", grant.id).execute(),
      );
      throw new ProblemException("unavailable");
    }
    return grant;
  }

  /** Append first, then delete: a revoked grant always has its ledger entry (a failed append leaves the grant). */
  async revokeGrant(orgId: string, userId: string, grantId: string): Promise<void> {
    const grant = await this.tenant.run(orgId, (tx) =>
      tx
        .selectFrom("oauth_connection_grants as g")
        .innerJoin("oauth_connections as c", (j) =>
          j.onRef("c.id", "=", "g.connection_id").onRef("c.org_id", "=", "g.org_id"),
        )
        .select(["g.id", "g.agent_id", "g.connection_id", "c.provider"])
        .where("g.id", "=", grantId)
        .where("c.user_id", "=", userId)
        .executeTakeFirst(),
    );
    if (!grant) throw new ProblemException("not-found");
    try {
      await this.audit.append({
        orgId,
        kind: "revoked",
        userId,
        grantId: grant.id,
        connectionId: grant.connection_id,
        agentId: grant.agent_id,
        provider: grant.provider,
      });
    } catch {
      throw new ProblemException("unavailable");
    }
    await this.tenant.run(orgId, (tx) => tx.deleteFrom("oauth_connection_grants").where("id", "=", grantId).execute());
  }
}

function toGrant(r: {
  id: string;
  agent_id: string;
  connection_id: string;
  provider: string;
  created_at: Date;
  expires_at: Date | null;
}): Grant {
  return {
    id: r.id,
    agent_id: r.agent_id,
    connection_id: r.connection_id,
    provider: r.provider,
    created_at: r.created_at.toISOString(),
    ...(r.expires_at ? { expires_at: r.expires_at.toISOString() } : {}),
  };
}
