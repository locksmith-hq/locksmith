import { Inject, Injectable } from "@nestjs/common";
import { sql } from "kysely";
import { AUDIT_SINK, type AdminAuditEvent, type AuditSink, DEV_AUTH_ACTOR } from "../audit/audit-sink.js";
import { ProblemException } from "../platform/problem.js";
import { TenantService } from "../tenant/tenant.service.js";
import { describe } from "./describe.js";
import { EmailDelivery } from "./email-delivery.js";
import { NotificationFanout } from "./fanout.js";
import {
  NotificationPayload,
  NotifyKind,
  type NotificationPage,
  type NotificationRule,
} from "./notifications.schemas.js";

/** Newest items returned per request; `unread_count` always counts every unread item. */
const INBOX_PAGE_SIZE = 100;
/** The channels an owner can switch here; Slack waits for t7's sealed webhook. */
const EDITABLE = new Set(["inbox", "email"]);

/**
 * The caller's inbox, and the org's rules (N1 groups 4 and 5). Inbox reads first bring the org's notifications up
 * to date and send what email is due, each in its own committed transaction, so a console that polls is enough to
 * deliver everything even where no background worker runs (a Lambda sleeps between requests). Reads and writes of
 * the request itself run in its tenant transaction, filtered by org and user.
 */
@Injectable()
export class NotificationsService {
  constructor(
    @Inject(TenantService) private readonly tenant: TenantService,
    @Inject(NotificationFanout) private readonly fanout: NotificationFanout,
    @Inject(EmailDelivery) private readonly email: EmailDelivery,
    @Inject(AUDIT_SINK) private readonly audit: AuditSink,
  ) {}

  private caller(): { orgId: string; userId: string } {
    const orgId = this.tenant.orgId();
    const userId = this.tenant.userId();
    // The inbox is a person's: the dev org header has no person, so it has no inbox.
    if (!orgId || !userId) throw new ProblemException("unauthenticated");
    return { orgId, userId };
  }

  private ownerOnly(): void {
    const role = this.tenant.role();
    if (this.tenant.userId() && role !== "owner" && role !== "admin") throw new ProblemException("forbidden");
  }

  /** Brings the org up to date: fan-out, then the email that is due. Never fails the read. */
  async catchUp(orgId: string): Promise<void> {
    await this.fanout.runOrg(orgId, { email: this.email.available });
    await this.email.deliverOrg(orgId);
  }

  async list(unreadOnly: boolean): Promise<NotificationPage> {
    const { orgId, userId } = this.caller();
    await this.catchUp(orgId);
    const tx = this.tenant.tx();
    let q = tx
      .selectFrom("notifications")
      .select(["id", "kind", "payload", "created_at", "read_at"])
      .where("org_id", "=", orgId)
      .where("user_id", "=", userId);
    if (unreadOnly) q = q.where("read_at", "is", null);
    const rows = await q.orderBy("created_at", "desc").orderBy("id", "desc").limit(INBOX_PAGE_SIZE).execute();
    const unread = await tx
      .selectFrom("notifications")
      .select((eb) => eb.fn.countAll<string>().as("n"))
      .where("org_id", "=", orgId)
      .where("user_id", "=", userId)
      .where("read_at", "is", null)
      .executeTakeFirstOrThrow();
    const items: NotificationPage["items"] = [];
    for (const r of rows) {
      // Re-parsed through the allow-list: a stored field outside it never reaches a response.
      const payload = NotificationPayload.safeParse(typeof r.payload === "string" ? JSON.parse(r.payload) : r.payload);
      const kind = NotifyKind.safeParse(r.kind);
      if (!payload.success || !kind.success) continue;
      items.push({
        id: r.id,
        kind: kind.data,
        ...describe(payload.data),
        payload: payload.data,
        created_at: new Date(r.created_at).toISOString(),
        read_at: r.read_at ? new Date(r.read_at).toISOString() : null,
      });
    }
    return { items, unread_count: Number(unread.n) };
  }

  /** Marks one of the caller's items read; idempotent. Another person's or org's id is a 404. */
  async markRead(id: string): Promise<void> {
    const { orgId, userId } = this.caller();
    const tx = this.tenant.tx();
    const row = await tx
      .selectFrom("notifications")
      .select("id")
      .where("id", "=", id)
      .where("org_id", "=", orgId)
      .where("user_id", "=", userId)
      .executeTakeFirst();
    if (!row) throw new ProblemException("not-found");
    await tx
      .updateTable("notifications")
      .set({ read_at: sql<Date>`now()` })
      .where("id", "=", id)
      .where("read_at", "is", null)
      .execute();
  }

  async markAllRead(): Promise<void> {
    const { orgId, userId } = this.caller();
    await this.tenant
      .tx()
      .updateTable("notifications")
      .set({ read_at: sql<Date>`now()` })
      .where("org_id", "=", orgId)
      .where("user_id", "=", userId)
      .where("read_at", "is", null)
      .execute();
  }

  /** `GET /v1/notification-rules`: the owner rows of the matrix, one per kind and channel. */
  async rules(): Promise<NotificationRule[]> {
    this.ownerOnly();
    const rows = await this.tenant
      .tx()
      .selectFrom("notification_rules")
      .select(["kind", "channel", "enabled"])
      .where("audience", "=", "owner")
      .orderBy("kind")
      .orderBy("channel")
      .execute();
    return rows.flatMap((r) => {
      const kind = NotifyKind.safeParse(r.kind);
      return kind.success && (r.channel === "inbox" || r.channel === "email" || r.channel === "slack")
        ? [{ kind: kind.data, channel: r.channel, enabled: r.enabled }]
        : [];
    });
  }

  /** `PUT /v1/notification-rules`: switches the listed rows. Rows not listed keep their state. */
  async setRules(rules: NotificationRule[]): Promise<NotificationRule[]> {
    this.ownerOnly();
    const orgId = this.tenant.orgId()!;
    const tx = this.tenant.tx();
    let changed = 0;
    for (const r of rules) {
      if (!EDITABLE.has(r.channel)) throw new ProblemException("unprocessable", "Slack is not available yet");
      const res = await tx
        .insertInto("notification_rules")
        .values({ org_id: orgId, kind: r.kind, channel: r.channel, audience: "owner", enabled: r.enabled })
        .onConflict((oc) =>
          oc
            .columns(["org_id", "kind", "channel"])
            .doUpdateSet({ enabled: r.enabled })
            .where("notification_rules.enabled", "<>", r.enabled),
        )
        .executeTakeFirst();
      changed += Number(res.numInsertedOrUpdatedRows ?? 0n);
    }
    if (changed > 0) await this.recordChange(orgId);
    return this.rules();
  }

  /** `GET /v1/notification-channels`. */
  async channels() {
    this.ownerOnly();
    const tx = this.tenant.tx();
    const on = await tx
      .selectFrom("notification_rules")
      .select("kind")
      .where("channel", "=", "email")
      .where("enabled", "=", true)
      .executeTakeFirst();
    const last = await tx
      .selectFrom("notification_deliveries")
      .select("state")
      .where("channel", "=", "email")
      .where("state", "<>", "pending")
      .orderBy("created_at", "desc")
      .limit(1)
      .executeTakeFirst();
    return {
      email: { available: this.email.available, enabled: !!on, delivery_failed: last?.state === "failed" },
      slack: { configured: false },
    };
  }

  /**
   * `PUT /v1/notification-channels`: email alerts on or off for the whole org. Off switches every email rule off;
   * on switches the default security kinds back on (pause, revoke, honey token).
   */
  async setChannels(enabled: boolean) {
    this.ownerOnly();
    const orgId = this.tenant.orgId()!;
    const tx = this.tenant.tx();
    const res = enabled
      ? await tx
          .updateTable("notification_rules")
          .set({ enabled: true })
          .where("channel", "=", "email")
          .where("audience", "=", "owner")
          .where("kind", "in", ["agents.paused", "session.revoked", "honey.triggered"])
          .where("enabled", "=", false)
          .executeTakeFirst()
      : await tx
          .updateTable("notification_rules")
          .set({ enabled: false })
          .where("channel", "=", "email")
          .where("enabled", "=", true)
          .executeTakeFirst();
    if (res.numUpdatedRows > 0n) await this.recordChange(orgId);
    return this.channels();
  }

  /** `POST /v1/notification-channels/test`: queues one email to the caller, about nothing that happened. */
  async sendTest(): Promise<{ state: "queued" | "unavailable" }> {
    this.ownerOnly();
    const { orgId, userId } = this.caller();
    if (!this.email.available) return { state: "unavailable" };
    const tx = this.tenant.tx();
    const row = await tx
      .insertInto("notifications")
      .values({
        org_id: orgId,
        user_id: userId,
        kind: "notification.test",
        payload: JSON.stringify({
          kind: "notification.test",
          actor: null,
          object_name: null,
          count: null,
          occurred_at: new Date().toISOString(),
          link: "/notifications",
        } satisfies NotificationPayload),
        // Already read: a test belongs in the mailbox, not in the inbox's unread count.
        read_at: sql<Date>`now()`,
      })
      .returning("id")
      .executeTakeFirstOrThrow();
    await tx
      .insertInto("notification_deliveries")
      .values({ org_id: orgId, notification_id: row.id, channel: "email", state: "pending" })
      .execute();
    return { state: "queued" };
  }

  private async recordChange(orgId: string): Promise<void> {
    const me = this.tenant.userId();
    const actor: AdminAuditEvent["actor"] = me ? { type: "user", id: me } : DEV_AUTH_ACTOR;
    await this.audit.appendAdmin({
      kind: "notification.rules_changed",
      orgId,
      actor,
      target: { type: "org", id: orgId },
      attrs: {},
    });
  }
}
