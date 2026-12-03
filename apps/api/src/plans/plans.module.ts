import { Module } from "@nestjs/common";
import { AuthModule } from "../auth/auth.module.js";
import { OrgBindingGuard } from "../auth/org-binding.guard.js";
import { UsersModule } from "../users/users.module.js";
import { EntitlementsController } from "./entitlements.controller.js";

/** Plans and limits (T12). The check itself, `Entitlements`, is in the tenant module so every module can ask it. */
@Module({
  imports: [AuthModule, UsersModule],
  providers: [OrgBindingGuard],
  controllers: [EntitlementsController],
})
export class PlansModule {}
