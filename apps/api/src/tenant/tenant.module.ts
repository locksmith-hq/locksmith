import { Global, Module } from "@nestjs/common";
import { APP_INTERCEPTOR } from "@nestjs/core";
import { ClsModule } from "nestjs-cls";
import { Entitlements } from "./entitlements.js";
import { ProjectAccess } from "./project-access.js";
import { TenantInterceptor } from "./tenant.interceptor.js";
import { TenantService } from "./tenant.service.js";

@Global()
@Module({
  imports: [ClsModule.forRoot({ global: true, middleware: { mount: true } })],
  providers: [TenantService, ProjectAccess, Entitlements, { provide: APP_INTERCEPTOR, useClass: TenantInterceptor }],
  exports: [TenantService, ProjectAccess, Entitlements],
})
export class TenantModule {}
