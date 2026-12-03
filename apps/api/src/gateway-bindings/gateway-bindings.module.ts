import { Module } from "@nestjs/common";
import { AuthModule } from "../auth/auth.module.js";
import { OrgBindingGuard } from "../auth/org-binding.guard.js";
import { ServiceOrgGuard } from "../auth/service-org.guard.js";
import { UsersModule } from "../users/users.module.js";
import { GatewayBindingsController, InternalGatewayBindingsController } from "./gateway-bindings.controller.js";
import { GatewayBindingsService } from "./gateway-bindings.service.js";

@Module({
  imports: [AuthModule, UsersModule],
  providers: [GatewayBindingsService, OrgBindingGuard, ServiceOrgGuard],
  controllers: [GatewayBindingsController, InternalGatewayBindingsController],
})
export class GatewayBindingsModule {}
