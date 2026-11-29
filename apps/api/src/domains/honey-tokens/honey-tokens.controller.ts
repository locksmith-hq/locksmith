import { Body, Controller, Delete, Get, HttpCode, Inject, Param, Post, UseGuards } from "@nestjs/common";
import { z } from "zod";
import { ProblemException } from "../../platform/problem.js";
import { OrgBindingGuard } from "../../auth/org-binding.guard.js";
import { TenantService } from "../../tenant/tenant.service.js";
import { NewHoneyToken } from "./honey-token.schemas.js";
import { HoneyTokensService, type HoneyTokenView } from "./honey-tokens.service.js";

const uuid = z.uuid();

/** An id that is not a uuid cannot name a row: answer as a missing resource, like an unknown one. */
function id(v: string): string {
  if (!uuid.safeParse(v).success) throw new ProblemException("not-found");
  return v;
}

/** Org-bound by the binding guard (a verified human, or the dev header with dev auth on); it fails closed. */
@Controller("v1/projects/:projectId/environments/:environmentId/honey-tokens")
@UseGuards(OrgBindingGuard)
export class HoneyTokensController {
  constructor(
    @Inject(HoneyTokensService) private readonly tokens: HoneyTokensService,
    @Inject(TenantService) private readonly tenant: TenantService,
  ) {}

  @Get()
  async list(
    @Param("projectId") projectId: string,
    @Param("environmentId") environmentId: string,
  ): Promise<{ items: HoneyTokenView[] }> {
    return { items: await this.tokens.list(this.scope(projectId, environmentId)) };
  }

  @Post()
  async create(
    @Param("projectId") projectId: string,
    @Param("environmentId") environmentId: string,
    @Body() body: unknown,
  ): Promise<HoneyTokenView> {
    const s = this.scope(projectId, environmentId);
    const parsed = NewHoneyToken.safeParse(body);
    if (!parsed.success) throw new ProblemException("unprocessable");
    return this.tokens.create(s, parsed.data);
  }

  @Post(":id/disable")
  @HttpCode(200)
  disable(
    @Param("projectId") projectId: string,
    @Param("environmentId") environmentId: string,
    @Param("id") tokenId: string,
  ): Promise<HoneyTokenView> {
    return this.tokens.disable(this.scope(projectId, environmentId), id(tokenId));
  }

  @Delete(":id")
  @HttpCode(204)
  async remove(
    @Param("projectId") projectId: string,
    @Param("environmentId") environmentId: string,
    @Param("id") tokenId: string,
  ): Promise<void> {
    await this.tokens.remove(this.scope(projectId, environmentId), id(tokenId));
  }

  private scope(projectId: string, environmentId: string) {
    const orgId = this.tenant.orgId();
    if (!orgId) throw new ProblemException("forbidden");
    return { orgId, projectId: id(projectId), environmentId: id(environmentId) };
  }
}
