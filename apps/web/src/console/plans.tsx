// Which plan each feature needs, and the lock that stands in for a feature the workspace's plan lacks. The
// prices and limits (the plan catalog) are not here: they come from the billing module, which is not open
// source (see paid.ts). Without it nothing is limited, as in a self-hosted install.
import { createContext, useContext } from "react";
import { Button } from "@locksmith-hq/ui/button";
import { PlanBadge } from "@locksmith-hq/ui/plan-badge";
import { UpgradeNotice } from "@locksmith-hq/ui/upgrade-notice";
import { paid } from "./paid";
import { selfHosted } from "./runtimeSettings";

/**
 * Where "Talk to us" goes: `VITE_SALES_URL` (a `mailto:` or `https:` address) of a cloud build. None on a self-hosted
 * install, whose plan does not change from the console, nor on a build that does not set it.
 */
export function salesLink(env: Record<string, unknown> = import.meta.env): string | undefined {
  if (selfHosted(env)) return undefined;
  const v = env["VITE_SALES_URL"];
  return typeof v === "string" && /^(mailto:|https:\/\/)\S+$/.test(v) ? v : undefined;
}

/** Whether the console offers to change the workspace's plan: never on a self-hosted install (it has no billing). */
export const offersUpgrade = (env: Record<string, unknown> = import.meta.env) => !selfHosted(env);

export type PlanId = "Free" | "Team" | "Business" | "Enterprise";

export interface Plan {
  id: PlanId;
  /** Price per month in dollars: per seat when `perSeat`. Null is "by quote". */
  monthly: number | null;
  /** The monthly price when billed yearly. */
  yearly: number | null;
  perSeat?: boolean;
  minSeats?: number;
  who: string;
  /** Null is unlimited. */
  users: number | null;
  projects: number | null;
  agents: number | null;
  identities: number | null;
  requests: number | null;
  auditDays: number | null;
  /** What going over an included amount costs, where the plan allows it. */
  overage?: string;
  features: string[];
}

const RANK: Record<PlanId, number> = { Free: 0, Team: 1, Business: 2, Enterprise: 3 };

/** What is not in every plan: the plan that has it, its key in the API's entitlements, its name, and one line on what it does. */
export const FEATURES = {
  groups: {
    plan: "Team",
    key: "groups",
    title: "Groups and project roles",
    about: "Give access to a group once instead of user by user, and choose what each role may do in a project.",
  },
  approvals: {
    plan: "Team",
    key: "approvals",
    title: "Approvals from other users",
    about:
      "Send an agent's or a teammate's request to another user or a group to approve. Approving your own agent's requests is in every plan.",
  },
  approvalPolicies: {
    plan: "Enterprise",
    key: "approval_policies",
    title: "Approval policies",
    about:
      "Ask for several approvals, in steps, for a change to a secret or an agent's call, and decide who may skip them in an emergency. One approval from another user is in Team.",
  },
  rotation: {
    plan: "Team",
    key: "secret_rotation",
    title: "Secret rotation",
    about: "Replace a secret on a schedule, everywhere it is used, without anyone handling the new value.",
  },
  channels: {
    plan: "Team",
    key: "notification_channels",
    title: "Email, Slack and webhook notifications",
    about:
      "Send notifications to your team where it already looks. The in-app inbox and email alerts to the workspace owners are in every plan.",
  },
  sso: {
    plan: "Team",
    key: "saml_sso",
    title: "Single sign-on (SSO)",
    about: "Users sign in through your identity provider, with OpenID Connect (OIDC).",
  },
  "ip-allowlist": {
    plan: "Team",
    key: "ip_allowlist",
    title: "IP allowlist",
    about: "The workspace opens only from the network addresses you list, such as your office or VPN.",
  },
  mcpRequests: {
    plan: "Enterprise",
    key: "mcp_approvals",
    title: "MCP server requests and approvals",
    about:
      "Members ask for an MCP server to be connected, and tool calls can wait for a yes from the server's stewards or an admin. Asking for access to a connected server works in every plan.",
  },
  dynamic: {
    plan: "Enterprise",
    key: "dynamic_secrets",
    title: "Dynamic secrets",
    about: "Credentials made for one session and gone when it ends, so there is no standing secret to leak.",
  },
  scim: {
    plan: "Enterprise",
    key: "scim",
    title: "SCIM provisioning",
    about: "Your identity provider adds and removes users through SCIM.",
  },
  customRoles: {
    plan: "Enterprise",
    key: "custom_roles",
    title: "Custom roles",
    about: "Define your own roles from the full list of permissions.",
  },
  streaming: {
    plan: "Enterprise",
    key: "audit_streaming",
    title: "Audit streaming",
    about: "Send every audit event to your own SIEM as it happens. Audit file export is in every plan.",
  },
  security: {
    plan: "Team",
    key: "security_watch",
    title: "Security watch",
    about:
      "Decoy secrets that raise an alert the moment anything touches them, an alert when someone guesses a user's 2FA codes, and the security page.",
  },
  securityResponse: {
    plan: "Enterprise",
    key: "security_response",
    title: "Security response",
    about:
      "Spot agents probing for secrets, tune every detection, send security events to signed webhooks, and quarantine an agent the moment it touches a decoy.",
  },
  certAlerts: {
    plan: "Team",
    key: "certificate_alerts",
    title: "Certificate expiry alerts",
    about:
      "Get told before a certificate or an authority ends, on the days you choose. Issuing and revoking are in every plan.",
  },
  appLimits: {
    plan: "Team",
    key: "mcp_app_limits",
    title: "App access limits",
    about: "Set the most any AI app may be authorized to do in this workspace, with a separate limit for production.",
  },
  changeApprovals: {
    plan: "Enterprise",
    key: "mcp_change_approvals",
    title: "Change approvals",
    about: "Have changes by AI apps, in production or in the areas you choose, wait until a user approves them.",
  },
  outsideRoot: {
    plan: "Enterprise",
    key: "external_certificate_authority",
    title: "Outside roots",
    about: "Run an authority under a root you already have, such as your corporate root, instead of a Locksmith root.",
  },
  recovery: {
    plan: "Team",
    key: "point_in_time_recovery",
    title: "Point-in-time recovery",
    about:
      "Restore a project to how it was at an earlier moment: deleted secrets, environments, bindings and settings come back. Restoring one secret's earlier version is in every plan.",
  },
  linkedWorkspaces: {
    plan: "Enterprise",
    key: "linked_workspaces",
    title: "Linked workspaces",
    about:
      "Give each team or subsidiary a workspace of its own on your company's contract. You see its users and usage, never its projects or secrets.",
  },
} as const satisfies Record<string, { plan: PlanId; key: string; title: string; about: string }>;
export type Feature = keyof typeof FEATURES;

/**
 * The workspace's plan, features and limits as the API reports them (`GET /v1/entitlements`), set when the console
 * reads a real workspace. They win over the catalog: the API is what enforces them.
 */
export const livePlan: {
  id?: PlanId;
  features?: readonly string[];
  users?: number | null;
  projects?: number | null;
  /** The longest a new share link may live, in days, and the most it may open. Null is no limit of the plan's. */
  shareDays?: number | null;
  shareViews?: number | null;
} = {};

/**
 * True when `plan` does not include the feature. For the plan the API reported, its feature list decides, so the console
 * never unlocks what the API would refuse; for any other plan (sample data, the plan pages) the catalog's order does.
 */
export const lacks = (plan: PlanId, feature: Feature) =>
  livePlan.features && livePlan.id === plan
    ? !livePlan.features.includes(FEATURES[feature].key)
    : RANK[plan] < RANK[FEATURES[feature].plan];

const PLAN_IDS: Record<string, PlanId> = {
  free: "Free",
  team: "Team",
  business: "Business",
  enterprise: "Enterprise",
};

/** Takes the API's answer; an answer it cannot read leaves the console on Free with no limits. */
export function setLivePlan(
  e: {
    plan: { id: string };
    features: readonly string[];
    limits: {
      users: number | null;
      projects: number | null;
      // An older API does not say.
      share_link_days?: number | null;
      share_link_views?: number | null;
    };
  } | null,
) {
  for (const k of Object.keys(livePlan)) delete livePlan[k as keyof typeof livePlan];
  if (!e) return;
  Object.assign(livePlan, {
    id: PLAN_IDS[e.plan.id] ?? "Free",
    features: e.features,
    users: e.limits.users,
    projects: e.limits.projects,
    shareDays: e.limits.share_link_days,
    shareViews: e.limits.share_link_views,
  });
}

/** A plan's limits on users and projects. Null is unlimited, which is also the answer with no catalog. */
export const planOf = (plan: PlanId): Pick<Plan, "users" | "projects"> =>
  livePlan.id === plan
    ? { users: livePlan.users ?? null, projects: livePlan.projects ?? null }
    : (paid.plans?.find((p) => p.id === plan) ?? { users: null, projects: null });

/** Problem type the API answers with when a plan's limit stops a create (403). */
export const PLAN_LIMIT = "urn:locksmith:problem:plan-limit";

/** The plan of the workspace on screen. */
export const PlanContext = createContext<PlanId>("Free");

/** True when the workspace's plan does not include the feature. */
export function useLocked(feature: Feature) {
  return lacks(useContext(PlanContext), feature);
}

/** The plan that brings a feature: on a self-hosted install every paid feature comes with an Enterprise licence. */
export const planFor = (feature: Feature): PlanId => (selfHosted() ? "Enterprise" : FEATURES[feature].plan);

/** On a self-hosted build with a licence page, the link to it: where a licence that unlocks the feature is added. */
export function LicenceLink({ variant = "outline" }: { variant?: "outline" | "default" }) {
  if (!selfHosted() || !paid.billing) return null;
  return (
    <Button asChild variant={variant} size={variant === "outline" ? "sm" : "default"}>
      <a href="#/billing">Enterprise licence</a>
    </Button>
  );
}

/** The plan's name with a lock, shown only while the feature is locked. */
export function GateBadge({ feature }: { feature: Feature }) {
  return useLocked(feature) ? <PlanBadge plan={planFor(feature)} /> : null;
}

/** The notice that stands in place of a locked page or section. */
export function Locked({ feature, size }: { feature: Feature; size?: "default" | "compact" }) {
  const f = FEATURES[feature];
  // The plan may have the feature while this build lacks its page: then there is nothing to upgrade to.
  const upgrade = useLocked(feature) && f.plan !== "Enterprise" && offersUpgrade();
  const sales = salesLink();
  return (
    <UpgradeNotice
      size={size}
      plan={planFor(feature)}
      title={f.title}
      action={
        selfHosted() ? (
          <LicenceLink variant="default" />
        ) : upgrade ? (
          <Button asChild>
            <a href="#/upgrade">Upgrade</a>
          </Button>
        ) : sales ? (
          <Button asChild variant="outline">
            <a href={sales}>Talk to us</a>
          </Button>
        ) : undefined
      }
    >
      {f.about}
    </UpgradeNotice>
  );
}

/** The feature a console address needs, if it is not in every plan. */
export function gateOf(route: string[]): Feature | undefined {
  const [page, , tab] = route;
  if (page === "secrets" && tab === "rotation") return "rotation";
  if (page === "secrets" && tab === "dynamic") return "dynamic";
  if (page === "secrets" && tab === "approvals") return "approvals";
  // Products other than Secrets live under #/app/{product}/{tab}.
  const app = page === "app" ? route[1] : undefined;
  if (app === "scan" && tab === "webhooks") return "securityResponse";
  if (app === "scan" && tab && ["overview", "decoys", "detections"].includes(tab)) return "security";
  if (page === "app" && route[1] === "certs" && tab === "alerts") return "certAlerts";
  if (page === "app" && route[1] === "certs" && tab === "outside-roots") return "outsideRoot";
  return undefined;
}
