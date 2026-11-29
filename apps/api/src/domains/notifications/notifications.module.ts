import { Module } from "@nestjs/common";
import { AuthModule } from "../../auth/auth.module.js";
import { OrgBindingGuard } from "../../auth/org-binding.guard.js";
import { UsersModule } from "../../users/users.module.js";
import { NotificationsController } from "./notifications.controller.js";
import { NotificationsService } from "./notifications.service.js";

@Module({
  imports: [AuthModule, UsersModule],
  controllers: [NotificationsController],
  providers: [NotificationsService, OrgBindingGuard],
})
export class NotificationsModule {}
