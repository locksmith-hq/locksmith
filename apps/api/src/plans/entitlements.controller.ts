import { Controller, Get, Inject, UseGuards } from "@nestjs/common";
import { OrgBindingGuard } from "../auth/org-binding.guard.js";
import { Entitlements } from "../tenant/entitlements.js";
import type { EntitlementsResponse } from "./plans.schemas.js";

/** Roadmap T12: what the bound workspace's plan allows. Any member may read it; the console shows it. */
@Controller("v1/entitlements")
export class EntitlementsController {
  constructor(@Inject(Entitlements) private readonly entitlements: Entitlements) {}

  @Get()
  @UseGuards(OrgBindingGuard)
  async get(): Promise<EntitlementsResponse> {
    const e = await this.entitlements.current();
    const [users, projects, agents, workload_identities] = await Promise.all([
      this.entitlements.used("users"),
      this.entitlements.used("projects"),
      this.entitlements.used("agents"),
      this.entitlements.used("workload_identities"),
    ]);
    return { ...e, usage: { users, projects, agents, workload_identities } };
  }
}
