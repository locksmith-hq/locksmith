import { Body, Controller, Get, HttpCode, Inject, Param, Post, Put, Query, UseGuards } from "@nestjs/common";
import { OrgBindingGuard } from "../auth/org-binding.guard.js";
import { pathId } from "../platform/paging.js";
import { ProblemException } from "../platform/problem.js";
import { NewNotificationChannels, NotificationQuery, NotificationRules } from "./notifications.schemas.js";
import { NotificationsService } from "./notifications.service.js";

/** The inbox (every member), and rules and channels (owners and admins): Nest-only routes (NC-1). */
@Controller("v1")
@UseGuards(OrgBindingGuard)
export class NotificationsController {
  constructor(@Inject(NotificationsService) private readonly svc: NotificationsService) {}

  @Get("notifications")
  list(@Query() query: unknown) {
    const q = NotificationQuery.safeParse(query);
    if (!q.success) throw new ProblemException("validation", "`unread` must be true or false");
    return this.svc.list(q.data.unread === "true");
  }

  @Post("notifications/read-all")
  @HttpCode(204)
  async readAll(): Promise<void> {
    await this.svc.markAllRead();
  }

  @Post("notifications/:id/read")
  @HttpCode(204)
  async read(@Param("id") id: string): Promise<void> {
    await this.svc.markRead(pathId(id));
  }

  @Get("notification-rules")
  async rules() {
    return { rules: await this.svc.rules() };
  }

  @Put("notification-rules")
  async putRules(@Body() body: unknown) {
    return { rules: await this.svc.setRules(NotificationRules.parse(body).rules) };
  }

  @Get("notification-channels")
  channels() {
    return this.svc.channels();
  }

  @Put("notification-channels")
  putChannels(@Body() body: unknown) {
    return this.svc.setChannels(NewNotificationChannels.parse(body).email.enabled);
  }

  @Post("notification-channels/test")
  @HttpCode(200)
  test() {
    return this.svc.sendTest();
  }
}
