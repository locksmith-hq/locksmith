import { Body, Controller, Delete, Get, HttpCode, Inject, Param, Post, Put, UseGuards } from "@nestjs/common";
import { OrgBindingGuard } from "../auth/org-binding.guard.js";
import { ServiceOrgGuard } from "../auth/service-org.guard.js";
import { pathId } from "../platform/paging.js";
import { GatewayBindingsService } from "./gateway-bindings.service.js";

/** The org's gateway bindings (GW-1): Nest-only routes (NC-1, AR-2). */
@Controller("v1/gateway-bindings")
@UseGuards(OrgBindingGuard)
export class GatewayBindingsController {
  constructor(@Inject(GatewayBindingsService) private readonly svc: GatewayBindingsService) {}

  @Get()
  async list() {
    return { items: await this.svc.list() };
  }

  @Post()
  @HttpCode(201)
  create(@Body() body: unknown) {
    return this.svc.create(body);
  }

  @Put(":bindingId")
  replace(@Param("bindingId") bindingId: string, @Body() body: unknown) {
    return this.svc.replace(pathId(bindingId), body);
  }

  @Delete(":bindingId")
  @HttpCode(204)
  async remove(@Param("bindingId") bindingId: string): Promise<void> {
    await this.svc.remove(pathId(bindingId));
  }
}

/**
 * The shared gateway's read of an org's bindings (service token plus `X-Locksmith-Org`). Its own path: the router
 * picks a server by path alone, and `PUT /internal/v1/gateway/bindings` (a fixed-org gateway's inventory) is Rust's.
 */
@Controller("internal/v1/gateway/org-bindings")
@UseGuards(ServiceOrgGuard)
export class InternalGatewayBindingsController {
  constructor(@Inject(GatewayBindingsService) private readonly svc: GatewayBindingsService) {}

  @Get()
  document() {
    return this.svc.document();
  }
}
