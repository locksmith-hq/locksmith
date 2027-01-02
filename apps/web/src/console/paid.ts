// The seam for what is not open source. The console in this repository is the free product. Paid pages and the
// billing page live in the private locksmith-cloud repository; its build copies them into ./paid (git-ignored
// here), and each file there calls registerPaid. Nothing in this repository may import from ./paid: the open
// build must work with the folder empty, and then every paid page shows its upgrade notice.
// One file name is part of the seam: `./paid/sso.tsx`. Its presence alone (checked before sign-in, without loading it)
// tells the sign-in page that the build has single sign-on and shows "Continue with SSO" (./main.tsx).
// Another is `./paid/gate.tsx`: loaded before sign-in, it registers the `Gate` a signed-out visitor sees.
import type { Client, Entitlements } from "@locksmith/control-plane-client";
import type { ComponentType } from "react";
import type { IconName } from "./kit";
import type { OpenStream } from "./live-updates";
import type { Plan, PlanId } from "./plans";

/**
 * A page a paid build adds to a product's menu, with its tabs. Each tab is a page of `pages`, by the key
 * "<product>/<tab>" ("secrets-lobby/<tab>" in Secret Management, whose "secrets/" pages are a project's, and
 * "hub/<tab>" in Administration, where a tab's address is "#/<tab>"), which draws its own locked notice where the plan does not have it. A tab whose page the build does not have is left out.
 */
export interface MenuPage {
  /** The product's id (`products` in ./data.ts), or "workspace" for Administration, and the page it comes after; without one it is last. */
  product: string;
  after?: string;
  id: string;
  label: string;
  icon: IconName;
  tabs: [tab: string, label: string][];
}

export interface Paid {
  /** Pages by the same key the open pages use ("secrets/rotation"), plus "members/groups", "members/group" (one
   * group's page, given its `id`), "members/roles" (the Roles tab, given the workspace's `users`; it shows on every
   * plan and says itself what a plan adds), "projects/members", "notifications/channels",
   * "environments/approvers" (a window over a project's Environments, for owners and admins: who approves agents' calls
   * in one, given the `project`, the `env` and `onClose`). "sessions/recordings" is the value of the Recording fact on a
   * session's page: links to what was recorded of its `conversation`, which is null when the agent did not say it.
   * "settings/sso/row" and "settings/scim/row" draw the whole row on Settings > Authentication, given its `badge` and
   * what it says while nothing is set up (`about`), and "settings/sso/page" and "settings/scim/page" are the pages behind
   * them (#/settings/scim/<tab>, given the `tab`). Without the page, its address opens Authentication (./nav.ts). */
  // Each page declares its own props; the place that renders it passes what that page takes.
  pages: Record<string, ComponentType<any>>; // eslint-disable-line @typescript-eslint/no-explicit-any
  /**
   * The permission a page's own API calls need, by the page's key ("billing" for the billing page), so the console shows
   * the way to it to whoever holds that permission (`opensPaid` in ./permissions.ts). A page with none named is shown
   * as in the open build: to owners and admins.
   */
  needs?: Record<string, string>;
  /** Pages this build adds to a product's menu. */
  menu?: MenuPage[];
  /** Buttons this build adds to the top bar, before the announcements. Each draws what it opens. */
  topBar?: ComponentType[];
  /**
   * Plan features (`FEATURES` in ./plans.tsx) whose page draws its own locked notice, because it still has something to
   * do after a workspace leaves the plan, such as deciding what already waits.
   */
  ownLock?: string[];
  /**
   * The usage and billing page. Without it the console has no billing link: a self-hosted install has no bill. It also
   * draws #/upgrade (every "Upgrade" link) for who can see the bill, and its own pages under #/billing, by the address.
   */
  billing?: ComponentType<{ ws: number; name: string; plan: PlanId; setPlan: (p: PlanId) => void }>;
  /** The plan catalog with its limits. Without it nothing is limited, as when self-hosted. */
  plans?: Plan[];
  /**
   * Choosing who has access to a new project (the Access section of the New project dialog (groups and project roles, Team)). Without it the
   * dialog says everyone in the workspace has access, as the open build gives every member every project.
   */
  projectAccess?: ProjectAccess;
  /**
   * The workspace's groups an invite can put a user in (groups and project roles, Team), by the API's group id. With
   * `projectAccess` it also tells the Invite users dialog that this build gives project roles at invite. Without it an
   * invite gives a workspace role only, as the open build gives every member every project.
   */
  inviteGroups?: () => Promise<{ id: string; name: string }[]>;
  /** Roles this build adds to owner, admin and member: the Users list shows who holds one and offers them. */
  memberRoles?: MemberRoles;
  /** Who a user reports to, on their page under User Management (`userId` is their public id; unset on sample data). */
  UserManager?: ComponentType<{ email: string; name: string; userId?: string }>;
  /**
   * Moves the workspace on screen to a plan through the API and answers its new entitlements. A dev build registers it
   * while no billing is connected; without it a real workspace's plan cannot be changed from the open console.
   */
  changePlan?: (plan: PlanId) => Promise<Entitlements>;
  /**
   * A notice shown above every page, such as a licence that ends soon or has lapsed. It draws nothing when there is
   * nothing to say, and decides from the viewer's role whether to say it. `isAdmin` is whether the viewer opens the
   * billing or licence page.
   */
  Banner?: ComponentType<{
    isAdmin: boolean;
    owner: boolean;
    /** On every page but Home and the billing or licence page: one short line, not the full notice (UX review M3). */
    compact?: boolean;
  }>;
  /**
   * Hold owners whose holds the Banner already explains ("billing"): the open console's hold notice leaves holds with
   * these key owners out, so a held workspace never reads the same thing twice.
   */
  holdOwners?: string[];
  /**
   * What a signed-out visitor sees in place of the sign-in page, such as the cloud's waiting list before launch. It
   * offers a way to the sign-in page (`showSignIn`) for the people who may already use the product, and gets the
   * sign-in page's `notice` (a refused sign-up comes back as one). Without it the sign-in page shows, as self-hosted.
   * A build that has one ships it as `./paid/gate.tsx`, which is loaded before sign-in (./main.tsx).
   */
  Gate?: ComponentType<{ notice?: string; showSignIn: () => void }>;
  /**
   * Opens this build's own live updates, where its API says `live_updates` is "ticket": the answer's body is the same
   * stream of server-sent events a self-hosted server sends (./live-updates.ts), whatever carries it.
   */
  openLive?: OpenStream;
}

/** A user or group given a role in a new project. `key` is the user's email or the group's id. */
export interface AccessPick {
  kind: "user" | "group";
  key: string;
  role: "Admin" | "Developer" | "Viewer";
}

export interface ProjectAccess {
  /** The dialog's picker: the users and groups chosen so far, and how to change them. */
  Picker: ComponentType<{ value: AccessPick[]; onChange: (picks: AccessPick[]) => void; disabled?: boolean }>;
  /** Gives each pick its role in the project just created (named as the console names it). */
  apply: (project: string, picks: AccessPick[]) => Promise<void>;
}

/** A role a build adds, by the API's id for it. */
export interface RoleChoice {
  id: string;
  name: string;
  /** Whether it opens every project, whatever projects the user was added to. */
  everyProject?: boolean;
}
/** The added role a user was given. One that has ended gives nothing. */
export interface HeldRole extends RoleChoice {
  ended?: boolean;
}
export interface MemberRoles {
  /** The roles that can be given, and who holds one, by email. */
  load: () => Promise<{ roles: RoleChoice[]; held: Map<string, HeldRole> }>;
  /** Gives a member the role with this id, or takes theirs away. */
  give: (email: string, role: string | null) => Promise<void>;
}

export const paid: Paid = { pages: {} };

/**
 * What a paid page may use of the console's control plane connection, set when the console reads one; both unset on
 * sample data, where a paid page shows its own sample rows. `send` reaches the routes a paid build adds to the API,
 * with the console's token and workspace; `id` is the API's id for a project or member the console names.
 */
export const live: {
  send?: Client["send"];
  id?: (kind: "project" | "member", key: string) => string | undefined;
} = {};

export function registerPaid(more: Partial<Paid>) {
  Object.assign(paid.pages, more.pages);
  if (more.needs) paid.needs = { ...paid.needs, ...more.needs };
  if (more.menu) paid.menu = [...(paid.menu ?? []), ...more.menu];
  if (more.topBar) paid.topBar = [...(paid.topBar ?? []), ...more.topBar];
  if (more.billing) paid.billing = more.billing;
  if (more.plans) paid.plans = more.plans;
  if (more.projectAccess) paid.projectAccess = more.projectAccess;
  if (more.inviteGroups) paid.inviteGroups = more.inviteGroups;
  if (more.memberRoles) paid.memberRoles = more.memberRoles;
  if (more.UserManager) paid.UserManager = more.UserManager;
  if (more.changePlan) paid.changePlan = more.changePlan;
  if (more.Banner) paid.Banner = more.Banner;
  if (more.Gate) paid.Gate = more.Gate;
  if (more.openLive) paid.openLive = more.openLive;
  if (more.ownLock) paid.ownLock = [...(paid.ownLock ?? []), ...more.ownLock];
  if (more.holdOwners) paid.holdOwners = [...(paid.holdOwners ?? []), ...more.holdOwners];
}
