// What the console shows, by the names its pages use.
import type { AgentProfile, Limits } from "@locksmith/control-plane-client";
import type { IconName } from "../kit";
import { kinds } from "./workspace";

/** A built-in policy the workspace enforces (owner decisions GP-1 to GP-7). Every policy ships on. */
export interface PolicyState {
  policy: "protect_production" | "agent_identity_grants_expire";
  enabled: boolean;
}

/** Production access on one project beyond its managers, as its Access > Production access tab lists it. */
export interface ProductionGrant {
  id: string;
  /** The member's email, or the group's id (groups are Team). */
  who: string;
  group: boolean;
  /** Unix seconds, or null until removed. */
  expires: number | null;
  reason: string;
}

/**
 * One key, or every secret of one environment, given to a person or a group (PK-1 to PK-7). It adds to their project
 * role, and every agent the person connected follows it.
 */
export interface PersonGrant {
  id: string;
  /** The member's email, or the group's id (groups are Team). */
  who: string;
  group: boolean;
  project: string;
  /** Null for every environment of the project, new ones included. */
  env: string | null;
  /** The one secret's id; null for every secret of the environment, new ones included. */
  secret: string | null;
  /** Also writes new versions; otherwise they see it and their agents use it. */
  canWrite: boolean;
  /** Unix seconds, or null until removed. */
  expires: number | null;
  given: number;
  /** Whether the viewer may renew or change it (they manage its project). */
  canManage: boolean;
}

export interface Project {
  id: string;
  description: string;
  /** The project's environments, in the order they are shown. Its own: copied from `defaults` when it was made. */
  envs: string[];
  /** The environments tagged production (any number, usually one). */
  prod: string[];
  /** What agents may do without asking, by environment; one that limits nothing has no entry. */
  agentLimits?: Record<string, EnvironmentLimits>;
  /** The project's picture (an image data URL); without one its initials show. */
  avatar?: string;
  /** Sample data only: with an API, the Compare tab reads it. */
  comparison?: Comparison;
}

/** Which differences between a project's environments are on purpose. */
export interface Comparison {
  /** The environments that are not compared. */
  leftOut: string[];
  /** The secrets each environment does without, by name. */
  notNeeded: Record<string, string[]>;
}

/** What agents may do without asking with an environment's secrets. */
export interface EnvironmentLimits {
  limits: Limits;
  /** They hold for agent identities too, not only for users' agents. */
  agentIdentities: boolean;
}

/** One environment of the workspace's starting list. */
export interface DefaultEnv {
  name: string;
  production: boolean;
}
export interface Grant {
  agent: string;
  expires: number | null;
  /** How the agent uses it: the gateway makes the call (`relay`) or vends short-lived credentials (`delegate`). */
  mode?: "relay" | "delegate";
  /** When it was given; unset on sample rows. */
  given?: number;
}
export interface Secret {
  id: string;
  project: string;
  env: string;
  name: string;
  version: number;
  updated: number;
  lastUsed: number | null;
  grants: Grant[];
  /** Only the workspace's owners and admins, the project's admins and those granted it reach it (PK-3). */
  restricted?: boolean;
  /** A decoy a paid build planted to catch whoever reaches for it: never counted as one of the workspace's secrets. */
  decoy?: boolean;
  /** A role of a cloud account the gateway signs in to with its own identity: it never has a value or a version. */
  cloudRole?: boolean;
  /** Its credential is made when it is used, so it never has a value or a version. */
  dynamic?: boolean;
}
export interface Agent {
  name: string;
  description: string;
  icon: IconName;
  machine: string;
  enrolled: number;
  /** Its last call through the gateway; null before the first one. */
  lastSeen: number | null;
  /** What Locksmith knows about it (whose it is, its client, where it is used); unset on sample rows. */
  profile?: AgentProfile;
  /** Set while it is blocked on sample data; a connected agent's block is in its profile. */
  block?: { until: string | null } | null;
  /** Rules on what it may call through the gateway; unset or null when it has none. */
  limits?: Limits | null;
}
export interface Session {
  id: string;
  agent: string;
  project: string;
  env: string;
  secrets: string[];
  started: number;
  /** Its last call. */
  lastSeen: number;
  /** `blocked`: its agent is blocked for now, so it is refused until the block ends. */
  state: "active" | "revoked" | "ended" | "blocked";
  endedAt?: number;
  /** What a session reported by the gateway is for (`http`, `git`, `aws`, `pg`, `mcp`): its first use; unset on sample rows. */
  kind?: string;
  /** Every kind of use the session made, in the order first used; unset on sample rows. */
  kinds?: string[];
  /** The agent's own id of the conversation the session is; none when the agent does not say it. */
  conversation?: string | null;
  /** Calls the gateway counted, and the caller's last address and User-Agent (admins only); unset on sample rows. */
  calls?: number;
  ip?: string | null;
  userAgent?: string | null;
}
export type Outcome = "ok" | "pending" | "denied" | "redaction_failed";
export interface Event {
  seq: number;
  at: number;
  /** The event's code (`relay.attempt`) from the control plane, or words on sample data. */
  label: string;
  /** A ledger reference (`secret:<id>`) from the control plane, or words on sample data. */
  target: string;
  actor: string;
  outcome: Outcome;
  digest: string;
  /** The upstream host a gateway event names, when it names one. */
  host?: string;
  /** Who approved the call the event belongs to (`user:<id>`). */
  approvedBy?: string;
  /** What it was about in words, for an event that no reference names: a file on a computer. */
  about?: string;
  /** The recording it is in, by public id. */
  recording?: string;
}

// The hub: every product, grouped. A product without `href` is on the roadmap and not built yet.
export interface Product {
  id: string;
  name: string;
  icon: IconName;
  tint: "a" | "b" | "c" | "d";
  group: string;
  blurb: string;
  href?: string;
}

/**
 * A workspace is the account (decision WA-1): it holds the plan, the members and the data. There is one kind (WA-2).
 * Its icon (the company logo, say) is an uploaded image.
 */
export interface Workspace {
  name: string;
  sub: string;
  /** An image as a data URL, once one is uploaded. */
  icon?: string;
  /** Where its data is stored (an AWS region code), as the control plane reports it; unset on sample data. */
  region?: string;
}
export interface Member {
  name: string;
  email: string;
  role: string;
  /** The user's groups, comma-separated (on sample data, their one group). */
  team: string;
  /** The user's groups by name, as the API lists them on every plan; unset on sample rows, which use `team`. */
  groups?: string[];
  /** The projects they can open, by name; unset where every member opens every project, and on sample rows. */
  projects?: string[];
  /** The user id from the control plane; unset on sample rows and pending invites. */
  id?: string;
  /** When the person was last active; unset when nothing reports it (the control plane does not, nor does an invite). */
  seen?: number;
  /** When the person joined; set for members read from the control plane, which reports no last-active time. */
  joined?: number;
  /** An invite that has not been accepted yet. */
  invited?: boolean;
  /** Set while an owner or admin blocks every agent of this person; `until` null lasts until unblocked. */
  agentsBlock?: { until: string | null } | null;
  /** The user's picture (an image data URL); without one their initials show. */
  avatar?: string;
}

/**
 * Every secret of one environment, or of a whole project (`env` null), given to an agent. Secrets (and environments)
 * added later are included; restricted secrets only when the giver managed the project.
 */
export interface AgentScopeGrant {
  id: string;
  /** The agent's name. */
  agent: string;
  project: string;
  env: string | null;
  /** Unix seconds, or null until removed. */
  expires: number | null;
  given: number;
  includesRestricted: boolean;
}

// Links that hand one secret to someone outside the workspace: a pasted value, or a saved secret's current version.
export interface Share {
  id: string;
  label: string;
  by: string;
  created: number;
  /** Null: no expiration. */
  expires: number | null;
  views: number;
  /** Null: no view limit. */
  maxViews: number | null;
  /** Worked out from the times and views when left out (sample rows). */
  state?: "active" | "expired" | "used" | "revoked" | "preparing" | "failed";
  /** The project it belongs to: a saved secret's, or the project whose page a value was pasted on. */
  project?: string;
  /** A saved secret, when one was shared. */
  secret?: { project: string; env: string; name: string };
  version?: number;
}

// Who can open which project. Org owners and admins reach every project; a member only the ones listed here.
export type ProjectRole = "Admin" | "Developer" | "Viewer";
/** A project one user can open: their role on it (null when only keys or environments were given to them). */
export interface UserProject {
  name: string;
  role: string | null;
  granted: boolean;
}
export interface Role {
  name: string;
  builtIn: boolean;
  can: string[];
}
export type Kind = (typeof kinds)[number];
export interface Connection {
  id: string;
  kind: Kind;
  provider: string;
  name: string;
  icon: IconName;
  uses: [product: string, what: string][];
  scope: string;
  problem?: string;
  /**
   * Whether it works, from its last check (design CV-2): active; needs a new sign-in (a revoked or expired token, an
   * uninstalled app); failing for another reason (the reason is in `problem`); or paused by a user. Unset: not checked.
   */
  status?: ConnectionStatus;
  /** When the status last changed, in seconds since the epoch. */
  since?: number;
}
export type ConnectionStatus = "active" | "reconnect" | "failing" | "paused";
