import { Inject, Injectable, ServiceUnavailableException } from "@nestjs/common";
import type { CoreClient } from "@locksmith/core-client";
import { sql } from "kysely";
import { AUDIT_SINK, type AdminAuditEvent, type AuditSink } from "../audit/audit-sink.js";
import { CORE_CLIENT } from "../core/core.tokens.js";
import { type Page, paged } from "../platform/paging.js";
import { ProblemException } from "../platform/problem.js";
import { Entitlements } from "../tenant/entitlements.js";
import { TenantService, type Tx } from "../tenant/tenant.service.js";
import type { AcceptedInvite, Invite, InviteCreated, Member } from "./members.schemas.js";
import type { OrgRole } from "./orgs.schemas.js";

const INVITE_COLS = [
  "id",
  "email",
  "role",
  "invited_by",
  "created_at",
  "expires_at",
  "accepted_at",
  "revoked_at",
] as const;
/** The shape of a token the core mints: 32 random bytes as base64url. */
const TOKEN = /^[A-Za-z0-9_-]{43}$/;

const iso = (d: Date) => new Date(d).toISOString();
const toInvite = (r: {
  id: string;
  email: string;
  role: string;
  invited_by: string;
  created_at: Date;
  expires_at: Date;
  accepted_at: Date | null;
  revoked_at: Date | null;
}): Invite => ({
  id: r.id,
  email: r.email,
  role: r.role as OrgRole,
  invited_by: r.invited_by,
  created_at: iso(r.created_at),
  expires_at: iso(r.expires_at),
  accepted_at: r.accepted_at && iso(r.accepted_at),
  revoked_at: r.revoked_at && iso(r.revoked_at),
});

/**
 * The role rules of member management (T6 spec "Roles and the last owner"): an owner manages everyone; an admin
 * manages admins and members but never touches an owner nor makes one; a member manages nobody.
 */
export function mayManage(actor: OrgRole | undefined, target: OrgRole, next?: OrgRole): boolean {
  if (actor === "owner") return true;
  return actor === "admin" && target !== "owner" && next !== "owner";
}

/**
 * Member management and invites of the bound org (T6 groups 5.1 to 5.3). Every write runs in the request's tenant
 * transaction and appends its ledger event before the transaction commits: a failed append throws, so the write is
 * rolled back and no action succeeds unaudited (decision 8). Writes need a signed-in person: the dev header names an
 * org but nobody to hold accountable, so it is refused as unauthenticated.
 */
@Injectable()
export class MembersService {
  constructor(
    @Inject(TenantService) private readonly tenant: TenantService,
    @Inject(AUDIT_SINK) private readonly audit: AuditSink,
    @Inject(CORE_CLIENT) private readonly core: Pick<CoreClient, "mintInviteToken" | "hashInviteToken">,
    @Inject(Entitlements) private readonly plan: Entitlements,
  ) {}

  private caller(): { me: string; orgId: string; tx: Tx } {
    const me = this.tenant.userId();
    if (!me) throw new ProblemException("unauthenticated");
    return { me, orgId: this.tenant.orgId()!, tx: this.tenant.tx() };
  }

  private event(kind: AdminAuditEvent["kind"], orgId: string, me: string, attrs: AdminAuditEvent["attrs"]) {
    return this.audit.appendAdmin({
      kind,
      orgId,
      actor: { type: "user", id: me },
      target: { type: "org", id: orgId },
      attrs,
    });
  }

  private async role(tx: Tx, orgId: string, userId: string): Promise<OrgRole | undefined> {
    const row = await tx
      .selectFrom("memberships")
      .select("role")
      .where("org_id", "=", orgId)
      .where("user_id", "=", userId)
      .executeTakeFirst();
    return row?.role as OrgRole | undefined;
  }

  /** Owners and admins manage invites; anyone else is refused. */
  private manager(): { me: string; orgId: string; tx: Tx; role: OrgRole } {
    const c = this.caller();
    // Read by the tenant transaction when it bound the org.
    const role = this.tenant.role();
    if (role !== "owner" && role !== "admin") throw new ProblemException("forbidden");
    return { ...c, role };
  }

  /**
   * Locks the org's owner rows (decision 5), in a fixed order so two requests cannot deadlock, then reads the
   * caller's and the target's roles. Every role change and removal takes this lock first, so two owners acting on
   * each other run one after the other; the one that waited finds its own role changed and is answered 409.
   */
  private async locked(tx: Tx, orgId: string, me: string, target: string) {
    const before = await this.role(tx, orgId, me);
    const owners = await tx
      .selectFrom("memberships")
      .select("user_id")
      .where("org_id", "=", orgId)
      .where("role", "=", "owner")
      .orderBy("user_id")
      .forUpdate()
      .execute();
    const mine = await this.role(tx, orgId, me);
    if (mine !== before) throw new ProblemException("conflict", "the caller's membership changed during the request");
    return { owners: owners.length, mine, theirs: await this.role(tx, orgId, target) };
  }

  /** `PATCH /v1/orgs/current/members/{user_id}`. */
  async setRole(target: string, next: OrgRole): Promise<Member> {
    const { me, orgId, tx } = this.caller();
    const { owners, mine, theirs } = await this.locked(tx, orgId, me, target);
    if (mine !== "owner" && mine !== "admin") throw new ProblemException("forbidden");
    if (!theirs) throw new ProblemException("not-found");
    if (!mayManage(mine, theirs, next)) throw new ProblemException("forbidden");
    if (theirs !== next) {
      if (theirs === "owner" && owners <= 1)
        throw new ProblemException("conflict", "the organization must keep at least one owner");
      await tx
        .updateTable("memberships")
        .set({ role: next })
        .where("org_id", "=", orgId)
        .where("user_id", "=", target)
        .execute();
      await this.event("member.role_changed", orgId, me, { member_id: target, role: next });
    }
    const row = await tx
      .selectFrom("memberships as m")
      .innerJoin("users as u", "u.id", "m.user_id")
      .select(["m.user_id", "u.email", "m.role", "m.created_at"])
      .where("m.org_id", "=", orgId)
      .where("m.user_id", "=", target)
      .executeTakeFirstOrThrow();
    return { user_id: row.user_id, email: row.email, role: row.role as OrgRole, created_at: iso(row.created_at) };
  }

  /** `DELETE /v1/orgs/current/members/{user_id}`: remove a member, or leave when the target is the caller. */
  async remove(target: string): Promise<void> {
    const { me, orgId, tx } = this.caller();
    const { owners, mine, theirs } = await this.locked(tx, orgId, me, target);
    const leaving = target === me;
    if (!leaving && mine !== "owner" && mine !== "admin") throw new ProblemException("forbidden");
    if (!theirs) throw new ProblemException("not-found");
    if (!leaving && !mayManage(mine, theirs)) throw new ProblemException("forbidden");
    if (theirs === "owner" && owners <= 1)
      throw new ProblemException("conflict", "the organization must keep at least one owner");
    // A request with no org selected acts in the person's personal org without a membership check, so that
    // membership must not end while the org is still their default.
    const personal = await tx
      .selectFrom("users")
      .select("id")
      .where("id", "=", target)
      .where("personal_org_id", "=", orgId)
      .executeTakeFirst();
    if (personal) throw new ProblemException("conflict", "a person cannot be removed from their personal organization");
    await tx.deleteFrom("memberships").where("org_id", "=", orgId).where("user_id", "=", target).execute();
    await this.event(leaving ? "member.left" : "member.removed", orgId, me, { member_id: target });
  }

  /**
   * `POST /v1/orgs/current/invites`. The token is minted and hashed by the Rust core (decision 9); only the hash is
   * stored and the token is returned this once. No email is sent (decision 4): the inviter passes the token on.
   */
  async invite(email: string, role: OrgRole): Promise<InviteCreated> {
    const { me, orgId, tx, role: mine } = this.manager();
    if (role === "owner" && mine !== "owner") throw new ProblemException("forbidden");
    // The plan's users count the people in the workspace and the invites still open.
    await this.plan.room("users");
    const minted = await this.core.mintInviteToken().catch(() => {
      // Never forward the cause: it could echo core response text.
      throw new ServiceUnavailableException();
    });
    const row = await tx
      .insertInto("invites")
      .values({
        org_id: orgId,
        email,
        role,
        token_hash: Buffer.from(minted.token_hash, "hex"),
        invited_by: me,
        expires_at: sql<Date>`now() + interval '7 days'`,
      })
      .returning(INVITE_COLS)
      .executeTakeFirstOrThrow();
    await this.event("member.invited", orgId, me, { invite_id: row.id, role });
    return { invite: toInvite(row), token: minted.token };
  }

  /** `GET /v1/orgs/current/invites`: every invite of the org, pending or not, ordered by id. */
  async invites(page: Page): Promise<{ items: Invite[]; next?: string }> {
    const { orgId, tx } = this.manager();
    let q = tx.selectFrom("invites").select(INVITE_COLS).where("org_id", "=", orgId);
    if (page.after) q = q.where("id", ">", page.after);
    const p = paged(
      await q
        .orderBy("id")
        .limit(page.limit + 1)
        .execute(),
      page,
    );
    return { ...p, items: p.items.map(toInvite) };
  }

  /** `DELETE /v1/orgs/current/invites/{invite_id}`: only an invite that is still open can be revoked. */
  async revoke(id: string): Promise<void> {
    const { me, orgId, tx } = this.manager();
    const row = await tx
      .updateTable("invites")
      .set({ revoked_at: sql<Date>`now()` })
      .where("org_id", "=", orgId)
      .where("id", "=", id)
      .where("accepted_at", "is", null)
      .where("revoked_at", "is", null)
      .returning("id")
      .executeTakeFirst();
    if (!row) throw new ProblemException("not-found");
    await this.event("invite.revoked", orgId, me, { invite_id: id });
  }

  /**
   * `POST /v1/invites/accept`. The invite belongs to another org than the one bound, so it is reached through the
   * transaction-local `app.invite_hash` and `app.login_user` settings (migration 0023), which show exactly that
   * invite and allow exactly one membership for the invited role. Every failure is the same 404 (decision 3): a
   * token that is malformed, unknown, expired, revoked or used, an address that does not match, or a person who is
   * a member already.
   */
  async accept(token: string): Promise<AcceptedInvite> {
    const { me, tx } = this.caller();
    const refused = new ProblemException("not-found");
    if (!TOKEN.test(token)) throw refused;
    const { token_hash } = await this.core.hashInviteToken(token).catch(() => {
      throw new ServiceUnavailableException();
    });
    const user = await tx
      .selectFrom("users")
      .select(["email", "email_verified"])
      .where("id", "=", me)
      .executeTakeFirst();
    await sql`select set_config('app.login_user', ${me}, true), set_config('app.invite_hash', ${token_hash}, true)`.execute(
      tx,
    );
    // The row lock makes the invite single use: a second accept waits here, then finds it accepted.
    const invite = await tx
      .selectFrom("invites")
      .select(["id", "org_id", "email", "role"])
      .where("token_hash", "=", Buffer.from(token_hash, "hex"))
      .where("accepted_at", "is", null)
      .where("revoked_at", "is", null)
      .where(sql<boolean>`expires_at > now()`)
      .forUpdate()
      .executeTakeFirst();
    if (!invite || !user?.email_verified || user.email?.toLowerCase() !== invite.email) throw refused;
    const role = invite.role as OrgRole;
    // The membership goes in while the invite is still open: that is what its insert policy checks.
    const joined = await tx
      .insertInto("memberships")
      .values({ org_id: invite.org_id, user_id: me, role })
      .onConflict((c) => c.columns(["org_id", "user_id"]).doNothing())
      .executeTakeFirst();
    if (!joined.numInsertedOrUpdatedRows) throw refused;
    await tx
      .updateTable("invites")
      .set({ accepted_at: sql<Date>`now()` })
      .where("id", "=", invite.id)
      .execute();
    await this.event("invite.accepted", invite.org_id, me, { invite_id: invite.id, member_id: me, role });
    return { org_id: invite.org_id, role };
  }
}
