import { Inject, Injectable, Logger, type OnModuleInit } from "@nestjs/common";
import type { PgBoss } from "pg-boss";
import { PG_BOSS } from "../jobs/jobs.service.js";
import { EmailDelivery } from "./email-delivery.js";
import { NotificationFanout } from "./fanout.js";

const NOTIFY_QUEUE = "notify.tick";

/**
 * In a long-running server, fan-out and email delivery also run every minute from pg-boss, so an event the
 * gateway writes while nobody has the console open still reaches people. In a Lambda the process sleeps between
 * requests, and inbox reads do the same work (see NotificationsService.catchUp).
 */
@Injectable()
export class NotificationJobs implements OnModuleInit {
  private readonly log = new Logger(NotificationJobs.name);

  constructor(
    @Inject(PG_BOSS) private readonly boss: PgBoss,
    @Inject(NotificationFanout) private readonly fanout: NotificationFanout,
    @Inject(EmailDelivery) private readonly email: EmailDelivery,
  ) {}

  async onModuleInit(): Promise<void> {
    await this.boss.createQueue(NOTIFY_QUEUE);
    await this.boss.work(NOTIFY_QUEUE, () => this.tick());
    await this.boss.schedule(NOTIFY_QUEUE, "* * * * *");
  }

  async tick(): Promise<void> {
    const written = await this.fanout.runAll({ email: this.email.available });
    const sent = await this.email.runAll();
    if (written || sent.sent || sent.failed)
      this.log.log(`notify.tick written=${written} sent=${sent.sent} failed=${sent.failed}`);
  }
}
