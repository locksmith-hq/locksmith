import { Inject, Injectable } from "@nestjs/common";
import { sql } from "kysely";
import { ClsService } from "nestjs-cls";
import { ProblemException } from "../platform/problem.js";
import { TenantService, type Tx } from "./tenant.service.js";

/**
 * What a workspace's plan allows (roadmap T12, decision PL-1). The one place in the API that reads a plan: every
 * other module asks `Entitlements`. The plans and their features and limits are rows (migration 0037), so a price or
 * limit change needs no release.
 *
 * The rules this keeps (AGENTS.md, decision OC-1):
 * - Unlock, export, read and write never ask: no method here takes a core operation.
 * - A limit only refuses creating one more. Nothing that exists is removed, locked or hidden.
 * - A workspace with no plan row, or whose plan has ended, is on Free. A plan with no number for a limit is
 *   unlimited, which is every limit in the open build: self-hosted has no limits.
 */

/** Paid features, by the stable key stored in `plans.features`. Approving your own agent's request is not here. */
export const FEATURES = [
  "groups",
  "approvals",
  "notification_channels",
  "saml_sso",
  "secret_rotation",
  "point_in_time_recovery",
  "ip_allowlist",
  "scim",
  "custom_roles",
  "approval_policies",
  "dynamic_secrets",
  "audit_streaming",
  "own_key",
  "dedicated_database",
  "sub_organizations",
] as const;
export type Feature = (typeof FEATURES)[number];

/** Limit keys, by the key stored in `plans.limits`. */
export const LIMITS = [
  "users",
  "projects",
  "environments_per_project",
  "agents",
  "workload_identities",
  "relayed_requests_per_month",
  "audit_days",
] as const;
export type Limit = (typeof LIMITS)[number];

/** The limits the API counts and enforces when something is created. */
type Counted = "users" | "projects" | "environments_per_project" | "agents" | "workload_identities";

const TITLES: Record<Counted, [one: string, many: string]> = {
  users: ["user", "users"],
  projects: ["project", "projects"],
  environments_per_project: ["environment in a project", "environments in a project"],
  agents: ["agent", "agents"],
  workload_identities: ["workload identity", "workload identities"],
};

export interface Plan {
  id: string;
  name: string;
  rank: number;
}

export interface WorkspaceEntitlements {
  plan: Plan;
  /** Who set the plan: `assigned` (an operator), `trial` or `billing`; `default` when the workspace has no row. */
  source: "default" | "assigned" | "trial" | "billing";
  seats: number | null;
  ends_at: string | null;
  features: Feature[];
  /** Null is unlimited. */
  limits: Record<Limit, number | null>;
}

const CLS_KEY = "entitlements";
const FREE: Plan = { id: "free", name: "Free", rank: 0 };

function limitOf(limits: unknown, key: Limit): number | null {
  const v = (limits as Record<string, unknown> | null)?.[key];
  return typeof v === "number" && Number.isInteger(v) && v >= 0 ? v : null;
}

@Injectable()
export class Entitlements {
  constructor(
    @Inject(TenantService) private readonly tenant: TenantService,
    @Inject(ClsService) private readonly cls: ClsService,
  ) {}

  /** The bound workspace's plan, features and limits, read once per request in its tenant transaction. */
  async current(): Promise<WorkspaceEntitlements> {
    const cached = this.cls.get<WorkspaceEntitlements | undefined>(CLS_KEY);
    if (cached) return cached;
    const e = await Entitlements.read(this.tenant.tx(), this.tenant.orgId()!);
    this.cls.set(CLS_KEY, e);
    return e;
  }

  /** Forgets the request's answer, for the route that changes a workspace's plan. */
  forget(): void {
    this.cls.set(CLS_KEY, undefined);
  }

  /** Reads one workspace's entitlements in `tx`, which must be bound to `orgId`. */
  static async read(tx: Tx, orgId: string): Promise<WorkspaceEntitlements> {
    const row = await tx
      .selectFrom("org_plans")
      .innerJoin("plans", "plans.id", "org_plans.plan_id")
      .select([
        "plans.id",
        "plans.name",
        "plans.rank",
        "plans.features",
        "plans.limits",
        "org_plans.seats",
        "org_plans.source",
        "org_plans.ends_at",
      ])
      .where("org_plans.org_id", "=", orgId)
      .where((eb) => eb.or([eb("org_plans.ends_at", "is", null), eb("org_plans.ends_at", ">", sql<Date>`now()`)]))
      .executeTakeFirst();
    const plan =
      row ??
      (await tx
        .selectFrom("plans")
        .select(["id", "name", "rank", "features", "limits"])
        .where("id", "=", FREE.id)
        .executeTakeFirst());
    const limits = Object.fromEntries(LIMITS.map((k) => [k, limitOf(plan?.limits, k)])) as Record<Limit, number | null>;
    const seats = row?.seats ?? null;
    // A plan sold per seat: the seats bought are the user limit.
    if (seats !== null) limits.users = seats;
    return {
      plan: plan ? { id: plan.id, name: plan.name, rank: plan.rank } : FREE,
      source: (row?.source as WorkspaceEntitlements["source"] | undefined) ?? "default",
      seats,
      ends_at: row?.ends_at ? new Date(row.ends_at).toISOString() : null,
      features: (plan?.features ?? []).filter((f): f is Feature => (FEATURES as readonly string[]).includes(f)),
      limits,
    };
  }

  async has(feature: Feature): Promise<boolean> {
    return (await this.current()).features.includes(feature);
  }

  /** Call at the top of a paid code path that creates or changes something: 403 `plan-feature` without it. */
  async require(feature: Feature): Promise<void> {
    if (!(await this.has(feature)))
      throw new ProblemException("plan-feature", `${feature} is not included in this plan`);
  }

  /** How many the workspace has of what a limit counts. */
  async used(key: Counted, projectId?: string): Promise<number> {
    const tx = this.tenant.tx();
    const n = (q: Promise<{ n: string | number | bigint } | undefined>) => q.then((r) => Number(r?.n ?? 0));
    switch (key) {
      case "users": {
        // People in the workspace, and the invites still open: each would add one.
        const members = await n(
          tx
            .selectFrom("memberships")
            .select((eb) => eb.fn.countAll().as("n"))
            .executeTakeFirst(),
        );
        const invited = await n(
          tx
            .selectFrom("invites")
            .select((eb) => eb.fn.countAll().as("n"))
            .where("accepted_at", "is", null)
            .where("revoked_at", "is", null)
            .where(sql<boolean>`expires_at > now()`)
            .executeTakeFirst(),
        );
        return members + invited;
      }
      case "projects":
        return n(
          tx
            .selectFrom("projects")
            .select((eb) => eb.fn.countAll().as("n"))
            .executeTakeFirst(),
        );
      case "environments_per_project":
        return n(
          tx
            .selectFrom("environments")
            .select((eb) => eb.fn.countAll().as("n"))
            .where("project_id", "=", projectId!)
            .executeTakeFirst(),
        );
      case "agents":
        return n(
          tx
            .selectFrom("agents")
            .select((eb) => eb.fn.countAll().as("n"))
            .executeTakeFirst(),
        );
      case "workload_identities":
        return n(
          tx
            .selectFrom("workload_identities")
            .select((eb) => eb.fn.countAll().as("n"))
            .executeTakeFirst(),
        );
    }
  }

  /**
   * Refuses creating `adding` more when the plan's limit would be passed: 403 `plan-limit`, whose detail names the
   * limit. Unlimited answers at once without counting. Two creates in the same workspace wait for each other here
   * (a transaction-scoped advisory lock), so they cannot both pass the last free place.
   */
  async room(key: Counted, opts: { projectId?: string; adding?: number } = {}): Promise<void> {
    const max = (await this.current()).limits[key];
    if (max === null) return;
    const adding = opts.adding ?? 1;
    const tx = this.tenant.tx();
    await sql`select pg_advisory_xact_lock(hashtextextended(${`plan-limit:${this.tenant.orgId()}:${key}`}, 0))`.execute(
      tx,
    );
    const used = await this.used(key, opts.projectId);
    if (used + adding > max) {
      const plan = (await this.current()).plan.name;
      throw new ProblemException("plan-limit", `The ${plan} plan includes ${max} ${TITLES[key][max === 1 ? 0 : 1]}`);
    }
  }
}

/**
 * For a test whose database has only some migrations (no `plans`): every limit unlimited, no paid feature. Use with
 * `overrideProvider(Entitlements).useValue(NO_PLAN)`.
 */
export const NO_PLAN: Pick<Entitlements, "current" | "has" | "require" | "room" | "used" | "forget"> = {
  current: async () => ({
    plan: FREE,
    source: "default",
    seats: null,
    ends_at: null,
    features: [],
    limits: Object.fromEntries(LIMITS.map((k) => [k, null])) as Record<Limit, number | null>,
  }),
  has: async () => false,
  require: async (f) => {
    throw new ProblemException("plan-feature", `${f} is not included in this plan`);
  },
  room: async () => {},
  used: async () => 0,
  forget: () => {},
};
