import { Module } from "@nestjs/common";
import { ConfigService } from "@nestjs/config";
import { AuthModule } from "../auth/auth.module.js";
import { OrgBindingGuard } from "../auth/org-binding.guard.js";
import { UsersModule } from "../users/users.module.js";
import { EmailDelivery } from "./email-delivery.js";
import { NotificationFanout } from "./fanout.js";
import { MAILER, mailerFromEnv } from "./mailer.js";
import { JobsModule } from "../jobs/jobs.module.js";
import { NotificationJobs } from "./notifications.jobs.js";
import { NotificationsController } from "./notifications.controller.js";
import { NotificationsService } from "./notifications.service.js";

/** The inbox, rules and channels routes, the fan-out and email delivery (change n1-notifications). */
@Module({
  imports: [AuthModule, UsersModule],
  controllers: [NotificationsController],
  providers: [
    OrgBindingGuard,
    NotificationFanout,
    EmailDelivery,
    NotificationsService,
    {
      provide: MAILER,
      inject: [ConfigService],
      useFactory: (config: ConfigService) =>
        mailerFromEnv({
          SMTP_HOST: config.get("SMTP_HOST"),
          SMTP_PORT: config.get("SMTP_PORT"),
          SMTP_FROM: config.get("SMTP_FROM"),
          SMTP_SECURE: config.get("SMTP_SECURE"),
          SMTP_USER: config.get("SMTP_USER"),
          SMTP_PASSWORD: config.get("SMTP_PASSWORD"),
          LOCKSMITH_MAIL_QUEUE_URL: config.get("LOCKSMITH_MAIL_QUEUE_URL"),
          AWS_REGION: config.get("AWS_REGION"),
        }),
    },
  ],
  exports: [NotificationFanout, EmailDelivery],
})
export class NotificationsModule {}

/** The pg-boss tick, apart from the routes so route tests need no queue. */
@Module({ imports: [JobsModule, NotificationsModule], providers: [NotificationJobs] })
export class NotificationJobsModule {}
