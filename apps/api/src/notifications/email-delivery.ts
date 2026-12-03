import { Inject, Injectable, Logger, Optional } from "@nestjs/common";
import { ConfigService } from "@nestjs/config";
import { sql } from "kysely";
import { AUDIT_SINK, type AuditSink } from "../audit/audit-sink.js";
import { KYSELY, type Database } from "../db/db.module.js";
import { TenantService } from "../tenant/tenant.service.js";
import { renderNotificationEmail } from "./email.js";
import { MAILER, MailError, type Mailer, type MailErrorCode } from "./mailer.js";
import { NotificationPayload } from "./notifications.schemas.js";

/** Final failure after this many tries (N1 decision 7). */
export const MAX_ATTEMPTS = 5;
/** Emails per org per minute (N1 risks); the rest wait for the next minute. */
const ORG_CAP_PER_MINUTE = 60;
/** Deliveries claimed per org and pass, so a request that delivers on the way stays quick. */
const BATCH = 20;
/** A claimed delivery is not tried by anyone else for this long (a process that dies mid-send frees it). */
const CLAIM_SECONDS = 120;

export interface DeliveryOutcome {
  sent: number;
  retried: number;
  failed: number;
}

/** Seconds before try `attempts + 1`: 30 s, 1, 2, 4 minutes. */
const backoffSeconds = (attempts: number) => 30 * 2 ** Math.max(0, attempts - 1);

/**
 * Email delivery (N1 task 5.1). Claims an org's pending email rows that are due (`FOR UPDATE SKIP LOCKED`, then a
 * short claim, so two processes never send the same row), renders each with react-email and hands it to the
 * mailer, then records a fixed outcome. Retries with backoff up to MAX_ATTEMPTS; the final failure appends one
 * `notification.delivery_failed` ledger event. Everything about it lives in the database, so it works the same in
 * a Lambda that sleeps between requests and in a long-running server.
 */
@Injectable()
export class EmailDelivery {
  private readonly log = new Logger(EmailDelivery.name);
  private readonly consoleUrl: string | undefined;

  constructor(
    @Inject(KYSELY) private readonly db: Database,
    @Inject(TenantService) private readonly tenant: TenantService,
    @Inject(AUDIT_SINK) private readonly audit: AuditSink,
    @Optional() @Inject(MAILER) private readonly mailer: Mailer | null,
    @Optional() @Inject(ConfigService) config?: ConfigService,
  ) {
    this.consoleUrl = config?.get<string>("LOCKSMITH_CONSOLE_URL") || undefined;
  }

  get available(): boolean {
    return !!this.mailer;
  }

  async runAll(): Promise<DeliveryOutcome> {
    const total: DeliveryOutcome = { sent: 0, retried: 0, failed: 0 };
    if (!this.mailer) return total;
    const orgs = await this.db.selectFrom("notification_cursors").select("org_id").execute();
    for (const { org_id } of orgs) {
      const o = await this.deliverOrg(org_id);
      total.sent += o.sent;
      total.retried += o.retried;
      total.failed += o.failed;
    }
    return total;
  }

  /** One org's due email deliveries. Never throws: a failure is logged by name only. */
  async deliverOrg(orgId: string): Promise<DeliveryOutcome> {
    const out: DeliveryOutcome = { sent: 0, retried: 0, failed: 0 };
    if (!this.mailer) return out;
    try {
      const claimed = await this.tenant.run(orgId, async (tx) => {
        const recent = await tx
          .selectFrom("notification_deliveries")
          .select((eb) => eb.fn.countAll<string>().as("n"))
          .where("channel", "=", "email")
          .where("sent_at", ">", sql<Date>`now() - interval '1 minute'`)
          .executeTakeFirstOrThrow();
        const room = Math.min(BATCH, ORG_CAP_PER_MINUTE - Number(recent.n));
        if (room <= 0) return [];
        const rows = await tx
          .selectFrom("notification_deliveries as d")
          .innerJoin("notifications as n", "n.id", "d.notification_id")
          .innerJoin("orgs as o", "o.id", "d.org_id")
          // A recipient who left the org is no longer visible here (migration 0025): the row then has no address.
          .leftJoin("users as u", "u.id", "n.user_id")
          .select(["d.id", "d.attempts", "n.payload", "u.email", "u.email_verified", "o.name as workspace"])
          .where("d.org_id", "=", orgId)
          .where("d.channel", "=", "email")
          .where("d.state", "=", "pending")
          .where("d.next_attempt_at", "<=", sql<Date>`now()`)
          .orderBy("d.created_at")
          .limit(room)
          .forUpdate("d")
          .skipLocked()
          .execute();
        if (rows.length) {
          await tx
            .updateTable("notification_deliveries")
            .set({ next_attempt_at: sql<Date>`now() + make_interval(secs => ${CLAIM_SECONDS})` })
            .where(
              "id",
              "in",
              rows.map((r) => r.id),
            )
            .execute();
        }
        return rows;
      });
      for (const r of claimed) {
        const payload = NotificationPayload.safeParse(
          typeof r.payload === "string" ? JSON.parse(r.payload) : r.payload,
        );
        if (!r.email || !r.email_verified || !payload.success) {
          await this.finish(orgId, r.id, r.attempts + 1, "email.no_recipient");
          out.failed += 1;
          continue;
        }
        try {
          const mail = await renderNotificationEmail(payload.data, {
            workspace: r.workspace,
            consoleUrl: this.consoleUrl,
          });
          await this.mailer.send({ ...mail, to: r.email, idempotencyKey: r.id });
          await this.record(orgId, r.id, { state: "sent", attempts: r.attempts + 1, code: null });
          out.sent += 1;
        } catch (err) {
          const e = err instanceof MailError ? err : new MailError("email.unreachable", false);
          const attempts = r.attempts + 1;
          if (e.final || attempts >= MAX_ATTEMPTS) {
            await this.finish(orgId, r.id, attempts, e.code);
            out.failed += 1;
          } else {
            await this.record(orgId, r.id, {
              state: "pending",
              attempts,
              code: e.code,
              retryIn: backoffSeconds(attempts),
            });
            out.retried += 1;
          }
        }
      }
    } catch (err) {
      this.log.error(`notify.deliver failed for one org: ${err instanceof Error ? err.name : "error"}`);
    }
    if (out.sent + out.retried + out.failed > 0) {
      this.log.log(`notify.deliver channel=email sent=${out.sent} retried=${out.retried} failed=${out.failed}`);
    }
    return out;
  }

  private record(
    orgId: string,
    id: string,
    r: { state: "pending" | "sent" | "failed"; attempts: number; code: MailErrorCode | null; retryIn?: number },
  ) {
    return this.tenant.run(orgId, (tx) =>
      tx
        .updateTable("notification_deliveries")
        .set({
          state: r.state,
          attempts: r.attempts,
          last_error_code: r.code,
          ...(r.state === "sent" ? { sent_at: sql<Date>`now()` } : {}),
          ...(r.retryIn !== undefined
            ? { next_attempt_at: sql<Date>`now() + make_interval(secs => ${r.retryIn})` }
            : {}),
        })
        .where("id", "=", id)
        .execute(),
    );
  }

  /** Marks the row failed, then appends the one ledger event (through the core, which fails closed). */
  private async finish(orgId: string, id: string, attempts: number, code: MailErrorCode) {
    await this.tenant.run(orgId, async (tx) => {
      await tx
        .updateTable("notification_deliveries")
        .set({ state: "failed", attempts, last_error_code: code })
        .where("id", "=", id)
        .execute();
      await this.audit.appendAdmin({
        kind: "notification.delivery_failed",
        orgId,
        actor: { type: "service", code: "control_plane" },
        target: { type: "org", id: orgId },
        attrs: { channel: "email", reason: code.replace("email.", "") },
        outcome: "error",
      });
    });
  }
}
