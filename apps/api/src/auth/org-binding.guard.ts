import { type CanActivate, type ExecutionContext, Inject, Injectable } from "@nestjs/common";
import type { Request } from "express";
import { ProblemException } from "../platform/problem.js";
import { TenantService } from "../tenant/tenant.service.js";
import { UsersService } from "../users/users.service.js";
import { AuthGuard } from "./auth.guard.js";
import { DEV_AUTH, DEV_ORG_HEADER, ORG_HEADER } from "./dev-auth.js";
import type { HumanIdentity } from "./human-auth.js";

type AuthedRequest = Request & { identity?: HumanIdentity };

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/**
 * Binds the request to an org (Rust `auth::OrgBinding`). A bearer token is a human credential: it
 * is verified and its user resolved (a first sign-in creates the personal org), and a bad one is
 * never downgraded to the dev header. `X-Locksmith-Org` picks one of the person's orgs (default: the
 * personal org) only after a membership check, and the person's role goes on the tenant context. Without a token, the dev header names the org only when dev
 * auth is on. Every failure is the same 401. The org goes on the tenant context, so the tenant
 * interceptor opens the request's transaction.
 */
@Injectable()
export class OrgBindingGuard implements CanActivate {
  constructor(
    @Inject(AuthGuard) private readonly auth: AuthGuard,
    @Inject(UsersService) private readonly users: UsersService,
    @Inject(TenantService) private readonly tenant: TenantService,
    @Inject(DEV_AUTH) private readonly devAuth: boolean,
  ) {}

  async canActivate(context: ExecutionContext): Promise<boolean> {
    const req = context.switchToHttp().getRequest<AuthedRequest>();
    if (req.headers.authorization !== undefined) {
      await this.auth.canActivate(context);
      const { orgId: personalOrgId, userId } = await this.users.resolve(req.identity!);
      const orgId = this.selected(req.headers[ORG_HEADER]) ?? personalOrgId;
      // The membership is checked in the request's own transaction, right after it binds the org
      // (`TenantService.runInRequest`, with the row locked): a non-member, a removed member and an
      // unknown org all get the same 404, and a miss never falls back to another org.
      this.tenant.setOrgId(orgId);
      this.tenant.setUserId(userId);
      return true;
    }
    if (!this.devAuth) throw new ProblemException("unauthenticated");
    const value = req.headers[DEV_ORG_HEADER];
    const orgId = typeof value === "string" ? value.trim() : "";
    if (!UUID.test(orgId)) throw new ProblemException("unauthenticated");
    this.tenant.setOrgId(orgId.toLowerCase());
    return true;
  }

  /** The org named by `X-Locksmith-Org`, if any; a malformed or repeated value is a 404 like an unknown org. */
  private selected(value: string | string[] | undefined): string | undefined {
    if (value === undefined) return undefined;
    const id = typeof value === "string" ? value.trim() : "";
    if (!UUID.test(id)) throw new ProblemException("not-found");
    return id.toLowerCase();
  }
}
