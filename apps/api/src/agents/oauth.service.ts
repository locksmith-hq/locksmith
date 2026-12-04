import { Inject, Injectable, ServiceUnavailableException } from "@nestjs/common";
import { sql } from "kysely";
import type { CoreClient } from "@locksmith/core-client";
import { AUDIT_SINK, type AuditSink } from "../audit/audit-sink.js";
import { CORE_CLIENT } from "../core/core.tokens.js";
import { ProblemException } from "../platform/problem.js";
import { ProjectAccess, type ProjectRole } from "../tenant/project-access.js";
import { TenantService } from "../tenant/tenant.service.js";
import { AgentTokensService } from "./agent-tokens.service.js";
import { AgentsService } from "./agents.service.js";
import { CHALLENGE, codeOrg, decodeClient, newCode, pkceMatches, redirectAllowed, sha256Hex } from "./oauth-clients.js";

/** How long an authorization code is good for. */
const CODE_TTL_MS = 60_000;
const MAX_STATE = 1024;
const MAX_SECRET_IDS = 200;

export interface Approval {
  clientId: string;
  redirectUri: string;
  codeChallenge: string;
  codeChallengeMethod: string;
  state?: string | undefined;
  /** Narrows the grants to these secrets (each must be one the person may use). Unset: every one they may use. */
  secretIds?: string[] | undefined;
  issuer: string;
}

/** An OAuth error for the token endpoint (RFC 6749 section 5.2). Never carries request data. */
export class OAuthError extends Error {
  constructor(
    readonly code: "invalid_request" | "invalid_grant" | "unsupported_grant_type" | "invalid_client",
    readonly description: string,
    readonly status = 400,
  ) {
    super(description);
  }
}

export interface TokenResponse {
  access_token: string;
  token_type: "Bearer";
  expires_in: number;
  refresh_token: string;
}

/**
 * The agent sign-in (change c1-connect-agent). `approve` runs as the signed-in person in the request's tenant
 * transaction: it makes the client's agent, grants it secrets and makes a one-time code. `exchange` and
 * `refresh` are the token endpoint: no person, the code or the refresh token is the credential.
 *
 * The refresh token is the agent's enrollment secret (`lse_...`), replaced when the code is exchanged, so the
 * code's client holds the only copy. It mints 15-minute agent tokens through the same check as
 * `POST /v1/agent-tokens`; deleting the agent (or replacing its secret) ends the connection. Nothing here logs
 * or stores a code, token or secret; a code is kept only as its SHA-256.
 */
@Injectable()
export class OAuthService {
  constructor(
    @Inject(TenantService) private readonly tenant: TenantService,
    @Inject(CORE_CLIENT) private readonly core: CoreClient,
    @Inject(AUDIT_SINK) private readonly audit: AuditSink,
    @Inject(AgentsService) private readonly agents: AgentsService,
    @Inject(AgentTokensService) private readonly tokens: AgentTokensService,
    @Inject(ProjectAccess) private readonly access: ProjectAccess,
  ) {}

  /**
   * The secrets the signed-in person may use themselves: enabled secrets of the projects where their role reads
   * values (`developer` or `admin`; a `viewer` sees names only). The agent never gets more than its person.
   */
  private async usableSecrets(): Promise<Set<string>> {
    const scope = await this.access.scope();
    const uses = (r: ProjectRole | undefined) => r === "developer" || r === "admin";
    let q = this.tenant.tx().selectFrom("secrets").select("id").where("disabled_at", "is", null);
    if (!uses(scope.everywhere)) {
      const projects = [...scope.projects].filter(([, r]) => uses(r)).map(([p]) => p);
      if (projects.length === 0) return new Set();
      q = q.where("project_id", "in", projects);
    }
    return new Set((await q.execute()).map((r) => r.id));
  }

  /** The client's name, or "<name> 2", "<name> 3"... when an agent of the workspace already has it (names are unique). */
  private async freeName(base: string): Promise<string> {
    const rows = await this.tenant
      .tx()
      .selectFrom("agents")
      .select("name")
      .where("name", "like", `${base.replace(/[\\%_]/g, (c) => `\\${c}`)}%`)
      .execute();
    const taken = new Set(rows.map((r) => r.name));
    if (!taken.has(base)) return base;
    for (let i = 2; ; i++) if (!taken.has(`${base} ${i}`)) return `${base} ${i}`;
  }

  async approve(a: Approval) {
    const client = decodeClient(a.clientId);
    if (!client) throw new ProblemException("validation", "unknown client");
    if (!redirectAllowed(client, a.redirectUri))
      throw new ProblemException("validation", "redirect_uri is not registered for this client");
    if (a.codeChallengeMethod !== "S256" || !CHALLENGE.test(a.codeChallenge))
      throw new ProblemException("validation", "a S256 code_challenge is required");
    if (a.state !== undefined && a.state.length > MAX_STATE)
      throw new ProblemException("validation", "state is too long");
    if ((a.secretIds?.length ?? 0) > MAX_SECRET_IDS) throw new ProblemException("validation", "too many secret_ids");

    const orgId = this.tenant.orgId()!;
    const tx = this.tenant.tx();
    const usable = await this.usableSecrets();
    let ids = usable;
    if (a.secretIds !== undefined) {
      ids = new Set(a.secretIds.map((i) => i.toLowerCase()));
      if (![...ids].every((i) => usable.has(i))) throw new ProblemException("not-found");
    }
    const { agent } = await this.agents.create(
      await this.freeName(client.name),
      `Connected from ${client.name} on the console`,
    );
    for (const id of ids) await this.agents.createGrant(agent.id, { secret_id: id, mode: "relay" });

    const { code, hash } = newCode(orgId);
    await tx
      .insertInto("agent_oauth_codes")
      .values({
        org_id: orgId,
        agent_id: agent.id,
        code_hash: hash,
        client_id: a.clientId,
        redirect_uri: a.redirectUri,
        code_challenge: a.codeChallenge,
        created_by: this.tenant.userId() ?? null,
        expires_at: new Date(Date.now() + CODE_TTL_MS),
      })
      .execute();

    const back = new URL(a.redirectUri);
    back.searchParams.set("code", code);
    if (a.state !== undefined) back.searchParams.set("state", a.state);
    back.searchParams.set("iss", a.issuer); // RFC 9207
    return { redirect_to: back.toString(), agent: { id: agent.id, name: agent.name }, granted: ids.size };
  }

  /** `grant_type=authorization_code`. */
  async exchange(p: {
    code: unknown;
    verifier: unknown;
    redirectUri: unknown;
    clientId: unknown;
  }): Promise<TokenResponse> {
    const orgId = codeOrg(p.code);
    if (!orgId) throw new OAuthError("invalid_grant", "the code is not valid");
    const hash = sha256Hex(p.code as string);
    try {
      return await this.tenant.run(orgId, async (tx) => {
        // The row lock makes one exchange win. A refused exchange rolls back, so the code stays good until it
        // expires (60 s): only the holder of the PKCE verifier can use it.
        const row = await tx
          .updateTable("agent_oauth_codes")
          .set({ used_at: sql<Date>`now()` })
          .where("code_hash", "=", hash)
          .where("used_at", "is", null)
          .returning(["agent_id", "client_id", "redirect_uri", "code_challenge", "expires_at"])
          .executeTakeFirst();
        if (!row || new Date(row.expires_at).getTime() < Date.now())
          throw new OAuthError("invalid_grant", "the code is not valid");
        if (p.clientId !== undefined && p.clientId !== row.client_id)
          throw new OAuthError("invalid_grant", "the code was issued to another client");
        if (p.redirectUri !== row.redirect_uri) throw new OAuthError("invalid_grant", "redirect_uri does not match");
        if (!pkceMatches(p.verifier, row.code_challenge))
          throw new OAuthError("invalid_grant", "code_verifier does not match");

        let enrollment: { secret: string; hash: string };
        let minted: { token: string; expires_in: number };
        try {
          const r = await this.core.generateEnrollmentSecret({ org_id: orgId, agent_id: row.agent_id });
          enrollment = { secret: r.enrollment_secret, hash: r.enrollment_hash };
        } catch {
          throw new ServiceUnavailableException();
        }
        const updated = await tx
          .updateTable("agents")
          .set({ enrollment_hash: enrollment.hash, updated_at: sql<Date>`now()` })
          .where("id", "=", row.agent_id)
          .executeTakeFirst();
        if (updated.numUpdatedRows === 0n) throw new OAuthError("invalid_grant", "the agent no longer exists");
        // Fail closed: the refresh token is handed out only once the change is on the ledger.
        await this.audit.appendAdmin({
          kind: "agent.rotated",
          orgId,
          actor: { type: "agent", id: row.agent_id },
          target: { type: "agent", id: row.agent_id },
          attrs: {},
        });
        try {
          minted = await this.core.mintAgentToken({ org_id: orgId, agent_id: row.agent_id });
        } catch {
          throw new ServiceUnavailableException();
        }
        return {
          access_token: minted.token,
          token_type: "Bearer" as const,
          expires_in: minted.expires_in,
          refresh_token: enrollment.secret,
        };
      });
    } catch (e) {
      if (e instanceof OAuthError || e instanceof ServiceUnavailableException) throw e;
      // A deleted org, an unknown org id or any other refusal of the transaction: the code does not work.
      if (e instanceof ProblemException) throw new OAuthError("invalid_grant", "the code is not valid");
      throw new ServiceUnavailableException();
    }
  }

  /** `grant_type=refresh_token`: the refresh token is the agent's enrollment secret; it is not replaced. */
  async refresh(refreshToken: unknown): Promise<TokenResponse> {
    if (typeof refreshToken !== "string" || refreshToken.length > 256)
      throw new OAuthError("invalid_grant", "the refresh token is not valid");
    try {
      const t = await this.tokens.mint(refreshToken);
      return {
        access_token: t.access_token,
        token_type: "Bearer",
        expires_in: t.expires_in,
        refresh_token: refreshToken,
      };
    } catch (e) {
      if (e instanceof ProblemException) throw new OAuthError("invalid_grant", "the refresh token is not valid");
      throw e;
    }
  }
}
