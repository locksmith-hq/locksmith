import { z } from "zod";
import { FEATURES, LIMITS } from "../tenant/entitlements.js";

const n = z.number().int().nullable();
/** One entry per limit key (`LIMITS`); null is unlimited. */
const LimitMap = z.object({
  users: n,
  projects: n,
  environments_per_project: n,
  agents: n,
  workload_identities: n,
  relayed_requests_per_month: n,
  audit_days: n,
} satisfies Record<(typeof LIMITS)[number], typeof n>);

/** `GET /v1/entitlements`: the bound workspace's plan, what it includes, and how much of each counted limit is used. */
export const EntitlementsResponse = z.object({
  plan: z.object({ id: z.string(), name: z.string(), rank: z.number().int() }),
  source: z.enum(["default", "assigned", "trial", "billing"]),
  seats: z.number().int().nullable(),
  ends_at: z.string().nullable(),
  features: z.array(z.enum(FEATURES)),
  /** Null is unlimited. */
  limits: LimitMap,
  /** How many the workspace has now, for the limits the API counts. */
  usage: z.object({
    users: z.number().int(),
    projects: z.number().int(),
    agents: z.number().int(),
    workload_identities: z.number().int(),
  }),
});
export type EntitlementsResponse = z.infer<typeof EntitlementsResponse>;
