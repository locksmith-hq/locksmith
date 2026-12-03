import { Inject, Injectable, Logger } from "@nestjs/common";
import { KYSELY, type Database } from "../db/db.module.js";
import { TenantService, type Tx } from "../tenant/tenant.service.js";
import { NotifyKind, type NotificationPayload, type NotifyChannel } from "./notifications.schemas.js";

/** Ledger rows read per org and pass. */
const BATCH = 500;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const REF = /^(user|agent|service|org|grant|secret|workload):([a-z0-9_.-]{1,64})$/i;

type Ref = { type: string; id: string };
const parseRef = (ref: string | null): Ref | null => {
  const m = ref ? REF.exec(ref) : null;
  return m ? { type: m[1]!.toLowerCase(), id: m[2]!.toLowerCase() } : null;
};

/** An `int` attribute of a ledger event (`{"<key>": {"int": n}}`), or null. Nothing else in `attrs` is read. */
function intAttr(attrs: unknown, key: string): number | null {
  const entry = attrs && typeof attrs === "object" ? (attrs as Record<string, unknown>)[key] : undefined;
  const v = entry && typeof entry === "object" ? (entry as Record<string, unknown>)["int"] : undefined;
  return typeof v === "number" && Number.isInteger(v) && v >= 0 ? v : null;
}

/** Where the console shows each kind (a route without the `#`). */
const LINKS: Record<NotifyKind, string> = {
  "agents.paused": "/access/agents",
  "agents.resumed": "/access/agents",
  "session.revoked": "/access/sessions",
  "agent.deleted": "/access/agents",
  "grant.revoked": "/access/grants",
  "relay.denied": "/access/grants",
  "git.denied": "/access/grants",
  "honey.triggered": "/access/activity",
  "notification.test": "/notifications",
};

export interface FanoutOptions {
  /** Whether this deployment can send email. Without a mail transport no email delivery row is written. */
  email: boolean;
}

/**
 * Fan-out from committed ledger rows (N1 decision 1). Per org: read `audit_events` after the cursor, keep the
 * notifiable kinds, resolve recipients from the rules matrix, write one inbox row per recipient and a delivery row
 * per channel, and advance the cursor, all in one transaction, so a rerun never duplicates and a rolled-back
 * request (whose ledger row never committed) notifies nobody.
 *
 * It runs when someone reads their inbox (the console polls while open, which suits a Lambda that sleeps between
 * requests) and from a pg-boss job in a long-running server.
 */
@Injectable()
export class NotificationFanout {
  private readonly log = new Logger(NotificationFanout.name);

  constructor(
    @Inject(KYSELY) private readonly db: Database,
    @Inject(TenantService) private readonly tenant: TenantService,
  ) {}

  /** One pass over every org. Returns the notifications written. */
  async runAll(opts: FanoutOptions): Promise<number> {
    // The cursor table is listable with no org bound (migration 0020); everything else needs one.
    const orgs = await this.db.selectFrom("notification_cursors").select("org_id").execute();
    let written = 0;
    for (const { org_id } of orgs) written += await this.runOrg(org_id, opts);
    return written;
  }

  /** One org, in its own committed transaction. A failure is logged by name and never thrown. */
  async runOrg(orgId: string, opts: FanoutOptions): Promise<number> {
    try {
      return await this.tenant.run(orgId, (tx) => this.processOrg(tx, orgId, opts));
    } catch (err) {
      // Fixed text: one org's failure must not stop the others or a request, and no row data is logged.
      this.log.error(`notify.fanout failed for one org: ${err instanceof Error ? err.name : "error"}`);
      return 0;
    }
  }

  async processOrg(tx: Tx, orgId: string, opts: FanoutOptions): Promise<number> {
    const cursor = await tx
      .selectFrom("notification_cursors")
      .select("last_seq")
      .where("org_id", "=", orgId)
      .forUpdate()
      .executeTakeFirst();
    if (!cursor) return 0;
    const events = await tx
      .selectFrom("audit_events")
      .select(["seq", "kind", "actor", "target", "attrs", "at"])
      .where("org_id", "=", orgId)
      .where("seq", ">", cursor.last_seq)
      .orderBy("seq")
      .limit(BATCH)
      .execute();
    if (events.length === 0) return 0;

    const rules = await tx
      .selectFrom("notification_rules")
      .select(["kind", "channel", "audience", "audience_user_id"])
      .where("org_id", "=", orgId)
      .where("enabled", "=", true)
      .execute();
    const owners = (
      await tx
        .selectFrom("memberships")
        .select("user_id")
        .where("org_id", "=", orgId)
        .where("role", "=", "owner")
        .execute()
    ).map((r) => r.user_id);
    const members = new Set(
      (await tx.selectFrom("memberships").select("user_id").where("org_id", "=", orgId).execute()).map(
        (r) => r.user_id,
      ),
    );

    let written = 0;
    for (const ev of events) {
      const kind = NotifyKind.safeParse(ev.kind);
      if (!kind.success) continue;
      const recipients = new Map<string, Set<NotifyChannel>>();
      for (const r of rules) {
        if (r.kind !== kind.data) continue;
        if (r.channel === "slack") continue; // waits for t7's sealed webhook (N1 group 7)
        if (r.channel === "email" && !opts.email) continue;
        const users = r.audience === "owner" ? owners : r.audience_user_id ? [r.audience_user_id] : [];
        for (const u of users) {
          // Only people still in the org; a rule naming someone who left reaches nobody.
          if (!members.has(u)) continue;
          (recipients.get(u) ?? recipients.set(u, new Set()).get(u)!).add(r.channel as NotifyChannel);
        }
      }
      if (recipients.size === 0) continue;
      const payload = await this.payload(tx, orgId, kind.data, ev);
      for (const [userId, channels] of recipients) {
        const row = await tx
          .insertInto("notifications")
          .values({ org_id: orgId, user_id: userId, kind: kind.data, payload: JSON.stringify(payload) })
          .returning("id")
          .executeTakeFirstOrThrow();
        await tx
          .insertInto("notification_deliveries")
          .values(
            [...channels].map((channel) => ({
              org_id: orgId,
              notification_id: row.id,
              channel,
              // The inbox row is its own delivery; email waits for the delivery job.
              state: channel === "inbox" ? "sent" : "pending",
            })),
          )
          .execute();
        written += 1;
      }
    }
    await tx
      .updateTable("notification_cursors")
      .set({ last_seq: events[events.length - 1]!.seq })
      .where("org_id", "=", orgId)
      .execute();
    return written;
  }

  /** The allow-listed payload: typed columns and names looked up by id. `attrs` is read for one integer only. */
  private async payload(
    tx: Tx,
    orgId: string,
    kind: NotifyKind,
    ev: { actor: string; target: string | null; attrs: unknown; at: Date | string },
  ): Promise<NotificationPayload> {
    const actor = parseRef(ev.actor);
    const target = parseRef(ev.target);
    return {
      kind,
      actor: actor ? await this.actor(tx, orgId, actor) : null,
      object_name: target ? await this.objectName(tx, orgId, target) : null,
      count: kind === "session.revoked" ? intAttr(ev.attrs, "sessions_revoked") : null,
      occurred_at: new Date(ev.at).toISOString(),
      link: LINKS[kind],
    };
  }

  private async actor(tx: Tx, orgId: string, ref: Ref): Promise<NotificationPayload["actor"]> {
    if (ref.type === "service") return { type: "service", id: ref.id, name: "Locksmith" };
    if (!UUID.test(ref.id)) return null;
    if (ref.type === "agent") {
      const name = await this.agentName(tx, orgId, ref.id);
      return { type: "agent", id: ref.id, name: name ?? "An agent" };
    }
    if (ref.type === "user") {
      // Visible while the person is a member of the bound org (migration 0025).
      const u = await tx.selectFrom("users").select("email").where("id", "=", ref.id).executeTakeFirst();
      return { type: "user", id: ref.id, name: u?.email ?? "A member" };
    }
    return null;
  }

  private async objectName(tx: Tx, orgId: string, ref: Ref): Promise<string | null> {
    if (!UUID.test(ref.id)) return null;
    if (ref.type === "agent") return this.agentName(tx, orgId, ref.id);
    if (ref.type === "grant") {
      const g = await tx
        .selectFrom("agent_grants as g")
        .innerJoin("agents as a", (j) => j.onRef("a.org_id", "=", "g.org_id").onRef("a.id", "=", "g.agent_id"))
        .select("a.name")
        .where("g.org_id", "=", orgId)
        .where("g.id", "=", ref.id)
        .executeTakeFirst();
      return g?.name ?? null;
    }
    return null;
  }

  private async agentName(tx: Tx, orgId: string, id: string): Promise<string | null> {
    const a = await tx
      .selectFrom("agents")
      .select("name")
      .where("org_id", "=", orgId)
      .where("id", "=", id)
      .executeTakeFirst();
    return a?.name ?? null;
  }
}
