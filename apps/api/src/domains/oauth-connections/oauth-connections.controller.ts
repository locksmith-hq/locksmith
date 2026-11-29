import { Body, Controller, Delete, Get, HttpCode, Inject, Param, Post, Req, UseGuards } from "@nestjs/common";
import type { Request } from "express";
import { AuthGuard } from "../../auth/auth.guard.js";
import type { HumanIdentity } from "../../auth/human-auth.js";
import { ProblemException } from "../../platform/problem.js";
import { UsersService } from "../../users/users.service.js";
import { grantIdParams, newGrant } from "./schemas.js";
import { OauthConnectionsService } from "./oauth-connections.service.js";

type RequestWithIdentity = Request & { identity?: HumanIdentity };

/**
 * Every route needs a verified human bearer token (`AuthGuard`; never the dev org header, since a
 * connection belongs to a person) and answers metadata only. The org and user come from `UsersService`.
 */
@Controller("v1/oauth")
@UseGuards(AuthGuard)
export class OauthConnectionsController {
  constructor(
    @Inject(UsersService) private readonly users: UsersService,
    @Inject(OauthConnectionsService) private readonly service: OauthConnectionsService,
  ) {}

  @Get("providers")
  async providers(@Req() req: RequestWithIdentity) {
    const user = await this.users.resolve(identity(req));
    return { items: await this.service.providers(user.orgId) };
  }

  @Get("connections")
  async connections(@Req() req: RequestWithIdentity) {
    const user = await this.users.resolve(identity(req));
    return { items: await this.service.connections(user.orgId, user.userId) };
  }

  @Get("connection-grants")
  async grants(@Req() req: RequestWithIdentity) {
    const user = await this.users.resolve(identity(req));
    return { items: await this.service.grants(user.orgId, user.userId) };
  }

  @Post("connection-grants")
  async createGrant(@Req() req: RequestWithIdentity, @Body() body: unknown) {
    const user = await this.users.resolve(identity(req));
    const parsed = newGrant.safeParse(body);
    if (!parsed.success) throw new ProblemException("validation");
    return this.service.createGrant(user.orgId, user.userId, parsed.data);
  }

  @Delete("connection-grants/:id")
  @HttpCode(204)
  async revokeGrant(@Req() req: RequestWithIdentity, @Param("id") id: string) {
    const user = await this.users.resolve(identity(req));
    const parsed = grantIdParams.safeParse({ id });
    if (!parsed.success) throw new ProblemException("validation");
    await this.service.revokeGrant(user.orgId, user.userId, parsed.data.id);
  }
}

function identity(req: RequestWithIdentity): HumanIdentity {
  if (!req.identity) throw new ProblemException("unauthenticated");
  return req.identity;
}
