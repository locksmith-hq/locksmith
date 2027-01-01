// Real data for the console. `load` reads the control plane once, before the first render, and replaces the sample
// rows in ./data with what it returns; the pages keep reading ./data. Sample rows for things the API cannot serve
// yet (groups, sharing, integrations) are removed, so nothing invented sits next to real data.
// shortcut: read once per page load. Changes go through `write`; an action that is not wired to it yet still
// changes only the page's own copy.
import { codeApi, type CodeApi, type CodeStatus, stepUpApi } from "./EmailCode";
import { withFreshCode } from "./stepUp";
import { agentAddresses } from "./agentLogin";
import { inUse, liveOffered, onLive, startLive, stopLive } from "./live-updates";
import { selfHosted, setting } from "./runtimeSettings";
import { detectService } from "@locksmith/service-catalog";
import {
  buildAgentPlatform,
  buildWorkloadIdentity,
  type AccessAnswer,
  type AccessGrant,
  type AccessRequest,
  type AgentGrant,
  type AgentScopeGrant,
  type AnnouncementList,
  type AgentSession,
  type AuditEvent,
  type AuditFilter,
  type Client,
  type DiagnosticExportFormat,
  type DiagnosticLogFilter,
  type Connection,
  type IntegrationProvider,
  type OAuthFlow,
  type OAuthFlowStarted,
  type AwsRoleSetup,
  type GcpAccessSetup,
  type GcpServiceAccountSetup,
  type GithubAppStatus,
  type GithubAppSetupStarted,
  type ConnectionChoice,
  type KmsGrant,
  type KmsKey,
  type KubernetesCluster,
  type ServiceAccount,
  type ServiceAccountGrant,
  type ServiceAccountTrust,
  type Trusted,
  type KmsKeyUpdate,
  type KmsDefaults,
  type KmsKeyVersion,
  type KmsPublicKey,
  type AgentApproval,
  type Limits,
  type ConnectionUpdate,
  type NewAccessRequest,
  type NewConnection,
  type NewSync,
  type Sync,
  type DatabaseAccount,
  type GatewayBinding,
  type GatewayBindingUpdate,
  type FindingDecision,
  type FindingFilter,
  type ScanSettings,
  type McpAccessScope,
  type McpRule,
  type McpServer,
  type McpServerPatch,
  type McpToolRisk,
  type McpAccountPatch,
  type NewMcpAccountSignIn,
  type NewMcpRule,
  type McpAccessPreviewRequest,
  type NewMcpServer,
  type NewMcpSignIn,
  type NewGatewayBinding,
  type Notification,
  type NotificationChannels,
  type NotificationRule,
  type SealKey,
  type Share,
  type WorkloadForm,
  type WorkspaceHold,
  type WorkloadIdentity,
} from "@locksmith/control-plane-client";
import { buildAuditExport } from "./audit-export";
import * as seed from "./data";
import { ADMIN_PAUSE } from "./holds";
import { opensByGrantOnly, setGrantOnlyProjects, setManagedProjects, setPermissions } from "./permissions";
import { requestsFrom } from "./pages/gateway-live";
import { toAction } from "./session-actions";
import { live, paid } from "./paid";
import { PLAN_LIMIT, setLivePlan } from "./plans";
import { setLiveFlags } from "./flags";
import { localZone } from "./time";
import type { Binding } from "./pages/bindings-data";
import { connectSetup, type SetupProgress } from "./setup-sync";

const secs = (iso: string) => Math.floor(Date.parse(iso) / 1000);

/** How many reads the first load runs at once when it fans out per project, environment or agent. */
const FAN_OUT = 6;
/** `items.map(fn)` with at most `limit` calls running at once; results keep the items' order. The first failure
 * rejects the whole, as `Promise.all` does, and no new call starts after it. */
export async function mapLimit<T, R>(items: readonly T[], limit: number, fn: (item: T, i: number) => Promise<R>) {
  const out = Array.from<R>({ length: items.length });
  let next = 0;
  let failed = false;
  const worker = async () => {
    while (!failed && next < items.length) {
      const i = next++;
      try {
        out[i] = await fn(items[i]!, i);
      } catch (e) {
        failed = true;
        throw e;
      }
    }
  };
  await Promise.all(Array.from({ length: Math.min(Math.max(1, limit), items.length) }, worker));
  return out;
}
const put = <T>(into: T[], rows: T[]) => void into.splice(0, into.length, ...rows);

/** One of the signed-in person's organizations, as `GET /v1/orgs` lists them. */
export interface OrgChoice {
  id: string;
  name: string;
  role: string;
}
const ORG_KEY = "locksmith.org";
const cap = (role: string) => role[0]!.toUpperCase() + role.slice(1);
let orgs: OrgChoice[] = [];
let chosen = -1;
// The organization the console is showing, for the calls that name it in their path.
let currentOrg = "";
/** The current org's `seal_ref`, what a pasted share value is bound to. */
let currentOrgRef = "";

/** The browser's IANA time zone (`Asia/Jerusalem`), or undefined when it gives none. Always the browser's, whatever
 * zone the viewer chose to see the console in: emails go to the person, not to this page. */
function browserTimeZone(): string | undefined {
  try {
    const zone = localZone();
    return zone && zone.length <= 64 ? zone : undefined;
  } catch {
    return undefined;
  }
}

/** Remembers, in this browser only, which organization to open next time. An id is not a secret. */
export function rememberOrg(orgId: string) {
  try {
    localStorage.setItem(ORG_KEY, orgId);
  } catch {
    // Storage can be blocked; the console then opens the first workspace the person is in.
  }
}
/**
 * The organization to open: the one this browser last chose if the person is still in it, else `fallback` (the
 * workspace whose single sign-on they came through), else the first one they are in.
 */
export function chooseOrg(list: OrgChoice[], fallback: string | null = null): OrgChoice | undefined {
  let want: string | null = null;
  try {
    want = localStorage.getItem(ORG_KEY);
  } catch {
    // As above.
  }
  return list.find((o) => o.id === want) ?? list.find((o) => o.id === fallback) ?? list[0];
}
/**
 * The organizations the console offers, and the workspace to open when nothing was chosen. Every workspace is one kind
 * (decision WA-2), so all of them show. A person who signed in through a workspace's own single sign-on (`GET /v1/me`
 * names it) opens that workspace first. The API's word counts only for a workspace the person is in.
 */
export function openableOrgs(
  list: OrgChoice[],
  singleSignOnWorkspace: string | null,
): { orgs: OrgChoice[]; ssoWorkspace: string | null } {
  const sso = list.some((o) => o.id === singleSignOnWorkspace) ? singleSignOnWorkspace : null;
  return { orgs: list, ssoWorkspace: sso };
}
/** Opens the console again on fresh data: everything is read once per page load. */
function reopen() {
  location.hash = "#/home";
  location.reload();
}
/** The workspace the console opens on: the chosen organization, or the sample data's organization. */
export const startWorkspace = () => (chosen >= 0 ? chosen : seed.workspaces.length > 1 ? 1 : 0);
/**
 * Opens another of the person's organizations: the page reloads on its data, since everything is read once
 * per page load. False on sample data, where the caller keeps its own behaviour.
 */
export function switchOrg(i: number): boolean {
  const o = orgs[i];
  if (!o) return false;
  rememberOrg(o.id);
  makeDefault(o.id);
  reopen();
  return true;
}

/** The workspace a link names (`#/export/<workspace>/…`, `#/workspace/<workspace>/…`), when the address is such a link. */
export const linkedOrg = (hash: string): string | undefined => /^#\/(?:export|workspace)\/([\w-]+)\//.exec(hash)?.[1];

/**
 * Whether a link's workspace is the one on screen (`open`), another one the user is in (`other`) or none of theirs.
 * With `go`, the console opens the other one, at the same address.
 */
export function openWorkspace(id: string, go = false): "open" | "other" | "none" {
  if (chosen < 0 || orgs[chosen]?.id === id) return "open";
  if (!orgs.some((o) => o.id === id)) return "none";
  if (go) {
    rememberOrg(id);
    location.reload();
  }
  return "other";
}

/**
 * Makes the workspace the one a request that names none acts in, as an agent's MCP calls do (`PUT
 * /v1/me/workspace`, decision WA-2). Only an explicit switch does this, not every request that names a workspace,
 * so a second tab on another workspace never moves an agent. Best effort: the console still opens it on failure.
 */
function makeDefault(id: string) {
  void api?.send("PUT", "/v1/me/workspace", { workspace: id }).catch(() => undefined);
}

let api: Client | undefined;
const setApi = (c: Client) => {
  api = c;
  // What a paid page may use of the connection (paid.ts): the same token and workspace, and the API's ids.
  live.send = c.send;
  live.id = (kind, key) => ids[kind].get(key);
};
// The console names things (a project, an agent); the API wants their ids.
/** A role on one project that an invite gives, as the console names it. */
export interface InviteProjectPick {
  project: string;
  role: seed.ProjectRole;
}

const ids = {
  project: new Map<string, string>(),
  env: new Map<string, string>(),
  agent: new Map<string, string>(),
  grant: new Map<string, string>(),
  // By email: the page knows people and invites by their address.
  member: new Map<string, string>(),
  invite: new Map<string, string>(),
  machine: new Map<string, string>(),
  // By name: the groups the members list names (paid builds), so a rule for a group can show its name.
  group: new Map<string, string>(),
};
/** The API id (`prj_…`) of the project the console shows by `name`, when it knows it. */
export const projectIdOf = (name: string): string | undefined => ids.project.get(name);
/** The API id of a project's environment, by their names, when the console knows it. */
export const environmentIdOf = (project: string, env: string): string | undefined => ids.env.get(`${project}/${env}`);
/** The console's name of a project from its API id (`prj_…`), so an address may name a project by either. */
export const projectNameOf = (id: string): string | undefined => {
  for (const [name, v] of ids.project) if (v === id) return name;
  return undefined;
};
/** Secrets a service account may read: one, or every secret of an environment (`secretId` null). */
export interface AccountAccess {
  id: string;
  project: string;
  env: string;
  secretId: string | null;
  includesRestricted: boolean;
  active: boolean;
  expiresAt: string;
}
export type GiveAccountAccess = Pick<AccountAccess, "project" | "env" | "secretId" | "includesRestricted"> & {
  /** Null for the longest the API allows. */
  expiresAt: string | null;
};
/** A Kubernetes cluster that pulls an environment, with the environment's name. */
export type LiveCluster = KubernetesCluster & { env: string };

// Each grant's mode and scope, by "<secret id>|<agent>", so changing its expiry (revoke, then grant) keeps them.
type GrantKind = { mode: AgentGrant["mode"]; scope: AgentGrant["scope"] };
const grantKind = new Map<string, GrantKind>();
// Workload identities (the Machine identities page), as the control plane lists them; empty on sample data.
let identities: WorkloadIdentity[] = [];
/** The organization's workload identities. The Machine identities page reads them once per project it opens. */
export const workloadIdentities = (): readonly WorkloadIdentity[] => identities;
/** The trusted agent platforms: workload identities of kind `wag`, which name no agent. */
export const agentPlatforms = (): readonly WorkloadIdentity[] => identities.filter((w) => w.issuer_kind === "wag");
/** "project" or "project/environment" for a platform's starting access, as the console names them. */
export const platformAccessNames = (w: WorkloadIdentity): string[] =>
  (w.access ?? []).map((a) => {
    const project = nameOf(ids.project, a.project_id) ?? a.project_id;
    const env = envName(project, a.environment_id);
    return env ? `${project}/${env}` : project;
  });
/** The agents the console knows on the control plane, including those created since the page loaded. */
export const agentNames = () => [...ids.agent.keys()];
/** Gateway bindings as the Bindings page keeps them. */
const bindingRows = (bs: GatewayBinding[]): Binding[] =>
  bs.map((b) => ({
    id: b.id,
    kind: b.kind,
    name: b.name,
    spec: b.spec,
    source: b.source,
  }));
/** An agent's own id (`agt_...`), which its code signs in with; undefined on sample data. */
export const agentIdOf = (name: string): string | undefined => ids.agent.get(name);
/** The console's name for an agent id, or the id itself for an agent it does not know. */
export const agentNameOf = (agentId: string) => [...ids.agent].find(([, v]) => v === agentId)?.[0] ?? agentId;
const orgRole = (role: string) => {
  const r = role.toLowerCase();
  if (r !== "owner" && r !== "admin" && r !== "member") throw new Error(`The control plane has no role named ${role}.`);
  return r;
};
const id = (kind: keyof typeof ids, key: string) => {
  const v = ids[kind].get(key);
  if (!v) throw new Error(`The console has no id for ${key}. Reload the page.`);
  return v;
};
const toEvent = (e: AuditEvent): seed.Event => ({
  seq: e.seq,
  at: secs(e.at),
  label: labelOf(e),
  target: aboutOf(e) ?? e.target ?? "",
  actor: e.actor,
  // Anything that is not a plain success, or a call still under way, reads as a denial, never as a success.
  outcome: e.outcome === "ok" || e.outcome === "pending" || e.outcome === "redaction_failed" ? e.outcome : "denied",
  digest: e.digest.slice(0, 8),
  ...hostOf(e.attrs),
  ...approverOf(e.attrs),
  ...recordedOf(e.attrs),
});
/** Which computer's recording an event is about, and the file it names: `{"computer": {"text": "dana-laptop"}}`. */
export function recordedOf(attrs: unknown): Pick<seed.Event, "about" | "recording"> {
  const text = (k: string) => {
    const v = (attrs as Record<string, { text?: unknown } | undefined> | null | undefined)?.[k]?.text;
    return typeof v === "string" ? v : "";
  };
  const about = [text("file"), text("computer")].filter(Boolean).join(" on ");
  // It goes into a link.
  const recording = /^rcd_[a-zA-Z0-9]{1,40}$/.exec(text("recording_id"))?.[0];
  return {
    ...(text("computer") && { about }),
    ...(recording && { recording }),
  };
}
/** Who let a held call through, as a reference (`user:<id>`). */
export const approverOf = (attrs: unknown): { approvedBy?: string } => {
  const by = (attrs as { approved_by?: { id?: unknown } } | null | undefined)?.approved_by?.id;
  return typeof by === "string" ? { approvedBy: `user:${by}` } : {};
};
/**
 * An environment change says which one it was (production tag, approval for secret changes, approvers), and the hold
 * behind Pause agents reads as the button does.
 */
export function labelOf(e: { kind: string; attrs?: unknown }): string {
  if (e.kind === "workspace.held" || e.kind === "workspace.released") {
    const hold = (e.attrs as { hold?: unknown } | null)?.hold;
    const key = typeof hold === "string" ? hold : (hold as { text?: unknown } | undefined)?.text;
    if (key !== ADMIN_PAUSE) return e.kind;
    return e.kind === "workspace.held" ? "agents.paused" : "agents.resumed";
  }
  if (e.kind !== "environment.changed") return e.kind;
  const attrs = e.attrs as Record<string, { code?: unknown } | undefined> | null;
  if (attrs?.change?.code === "approvers") return "environment.approvers_set";
  if (attrs?.change?.code === "agent_approvers") return "environment.agent_approvers_set";
  if (attrs?.change?.code === "approval_policy") return "environment.approval_policy_set";
  if (attrs?.change?.code === "agent_limits") return "environment.agent_limits_set";
  if (attrs?.change?.code === "comparison") return "environment.comparison_set";
  const approval = attrs?.require_approval?.code;
  if (approval) return approval === "on" ? "environment.approval_on" : "environment.approval_off";
  const tag = attrs?.production?.code;
  return tag === "on" ? "environment.tagged_production" : tag === "off" ? "environment.untagged_production" : e.kind;
}
/**
 * What a workspace event is about, when its attributes name it. Such events target the workspace itself
 * (`org:<id>`), which says nothing on a row: an environment, a project or a member says what changed. The refs are
 * joined with a space, the member first (`user:<id> environment:<project id>/<id>`); `targetName` reads them.
 */
export function aboutOf(e: { target?: string | null; attrs?: unknown }): string | undefined {
  if (!e.target?.startsWith("org:")) return undefined;
  const attrs = e.attrs as Record<string, { id?: unknown } | undefined> | null;
  const idOf = (k: string) => {
    const v = attrs?.[k]?.id;
    return typeof v === "string" && v ? v : undefined;
  };
  const member = idOf("member_id");
  const project = idOf("project_id");
  const env = idOf("environment_id");
  const refs = [
    member && `user:${member}`,
    env ? `environment:${project ?? "unknown"}/${env}` : project && `project:${project}`,
  ].filter((r): r is string => !!r);
  return refs.length ? refs.join(" ") : undefined;
}
/** The `host` attribute of a gateway event: `{"host": {"host": "api.example.com"}}` or a plain string. */
function hostOf(attrs: unknown): { host?: string } {
  const h = (attrs as { host?: unknown } | null)?.host;
  const v = typeof h === "string" ? h : (h as { host?: unknown } | undefined)?.host;
  return typeof v === "string" ? { host: v } : {};
}
// Where the next page of older audit events starts; null when everything is loaded, or on sample data.
let older: string | null = null;
/** True while the control plane has audit events older than those shown. */
export const hasOlderEvents = () => older !== null;

/**
 * The control-plane ids behind the names the console shows, for the Activity filters. Each answers an empty list for a
 * name it does not know (on sample data, every name).
 */
export const auditIds = {
  agent: (name: string) => [ids.agent.get(name)].filter((v): v is string => !!v),
  member: (email: string) => [ids.member.get(email)].filter((v): v is string => !!v),
  project: (name: string) => [ids.project.get(name)].filter((v): v is string => !!v),
  /** Every environment of that name, in the projects given (all projects when none are). */
  env: (name: string, projects: readonly string[] = []) =>
    [...ids.env]
      .filter(([k]) => {
        const [p, e] = k.split("/");
        return e === name && (!projects.length || projects.includes(p!));
      })
      .map(([, v]) => v),
};

/**
 * The API's id for an agent (by name), a member (by email) or a project (by name), and back. Undefined for one the
 * console does not know, and always on sample data.
 */
export const apiIdOf = (kind: "agent" | "member" | "project" | "group", key: string): string | undefined =>
  ids[kind].get(key);
export const apiNameOf = (kind: "agent" | "member" | "project" | "group", value: string): string | undefined =>
  [...ids[kind]].find(([, v]) => v === value)?.[0];

/** The names of the groups the console knows: those its members are in. */
export const groupNames = (): string[] => [...ids.group.keys()].sort((a, b) => a.localeCompare(b));

/** A user's public id (`usr_...`) by their email, when the console knows them as a member. */
export const userIdOf = (email: string): string | undefined => ids.member.get(email);
/** The email of the member with public id `userId`, when the console knows them. */
export const emailOfUser = (userId: string): string | undefined => [...ids.member].find(([, v]) => v === userId)?.[0];

/** A ledger reference (`agent:<id>`, `user:<id>`, `secret:<id>`) by the name the console shows for it. */
export function refName(ref: string): string {
  const [type, id] = ref.split(":") as [string, string | undefined];
  if (!id) return ref;
  // The API names a row that is gone (a user who left the workspace) `unknown`.
  if (id === "unknown")
    return type === "user" ? "Former user" : type === "project" ? "A removed project" : `Removed ${type}`;
  if (type === "agent") return agentNameOf(id);
  // A user who is no longer a member is not in the member list, so their address is not known here.
  if (type === "user") return [...ids.member].find(([, v]) => v === id)?.[0] ?? "Former user";
  if (type === "project") return apiNameOf("project", id) ?? "A removed project";
  if (type === "environment") {
    const [projectId, envId] = id.split("/") as [string, string | undefined];
    const key = [...ids.env].find(([, v]) => v === envId)?.[0];
    if (key) return key;
    const project = apiNameOf("project", projectId);
    return project ? `${project}/a removed environment` : "A removed environment";
  }
  if (type === "secret") {
    const s = seed.secrets.find((x) => x.id === id);
    // A decoy is kept out of the secret lists, and a deleted secret is gone from them.
    return s ? `${s.project}/${s.env}/${s.name}` : "A hidden or removed secret";
  }
  if (type === "service") return "Locksmith";
  if (type === "grant") {
    // Grants are known by "<secret id>|<agent>": name the agent and the secret.
    const key = [...ids.grant].find(([, v]) => v === id)?.[0];
    if (!key) return "An agent's grant";
    const [secretId, agent] = key.split("|") as [string, string];
    const secret = refName(`secret:${secretId}`);
    return `${agent} on ${secret}`;
  }
  if (type === "workload") return [...ids.machine].find(([, v]) => v === id)?.[0] ?? "A workload identity";
  if (type === "serviceaccount") return "A service account";
  // Workspace events (a rename, a policy, an environment) target the workspace itself.
  if (type === "org") return id === currentOrg ? "This workspace" : "Another workspace";
  return ref;
}

/** An event's target, or the refs `aboutOf` put there, by the names the console shows ("dana@acme.example on pay"). */
export const targetName = (target: string): string => {
  const parts = target.split(" ").filter(Boolean);
  // Free text (sample data, "a → b") is shown as is; only a run of refs reads as "<member> on <place>".
  return parts.every((p) => p.includes(":")) ? parts.map(refName).join(" on ") : target;
};

const iso = (ts: number | null) => (ts === null ? null : new Date(ts * 1000).toISOString());

/**
 * The seal-key signer's public key, built into the console (`VITE_SEAL_VERIFYING_KEY`), or for a self-hosted build
 * the one in the server's `/config.json` (./runtimeSettings.ts), as trusted as the script itself. It is never taken from the
 * API: a key the API serves is trusted only if this key signed it.
 */
function pinnedSealKey(): string {
  const k = setting("VITE_SEAL_VERIFYING_KEY");
  if (!k) throw new Error("This console was built without a seal verifying key, so it cannot encrypt a value.");
  return k;
}

// Loaded on first use: the sealing code is WebAssembly that most pages never need. One import for the page's life.
let sealer: Promise<typeof import("@locksmith/seal")> | undefined;
export const loadSealer = () =>
  (sealer ??= import("@locksmith/seal").catch((e: unknown) => {
    sealer = undefined;
    throw e;
  }));

// Each environment's seal key, fetched once per page. Only its public half and signature are here, and `sealValue`
// checks that signature against the pinned key on every write, so a kept key is trusted no more than a fresh one.
// A failed fetch or write drops it, so a rotated key is fetched again on the next try.
const sealKeys = new Map<string, Promise<SealKey>>();
function sealKey(pid: string, eid: string): Promise<SealKey> {
  let k = sealKeys.get(eid);
  if (!k) {
    k = api!.getSealKey(pid, eid);
    sealKeys.set(eid, k);
    k.catch(() => sealKeys.delete(eid));
  }
  return k;
}

/**
 * Starts loading what a sealed write needs (the WebAssembly sealer and the environment's seal key) while the person is
 * still typing, so Save only waits for the write itself. Safe to call often; does nothing on sample data.
 */
export function warmSeal(project: string, env: string) {
  if (!api) return;
  try {
    const pid = id("project", project);
    void loadSealer().catch(() => undefined);
    void sealKey(pid, id("env", `${project}/${env}`)).catch(() => undefined);
  } catch {
    // An unknown id is reported by the write itself.
  }
}

/** `secretRef` is the secret's `seal_ref`: the internal id the value is bound to, opaque to the console. */
async function writeSealed(
  pid: string,
  eid: string,
  secretId: string,
  secretRef: string,
  version: number,
  value: string,
) {
  const verifyingKey = pinnedSealKey();
  const [{ sealValue }, key] = await Promise.all([loadSealer(), sealKey(pid, eid)]);
  try {
    const sealed = await sealValue({
      value,
      verifyingKey,
      key,
      environmentId: eid,
      secretRef,
      version,
    });
    // A known service is detected here, on the plaintext, so the API learns only its id (GW-2).
    const service = detectService(value)?.id;
    const v = await api!.createSealedVersion(pid, eid, secretId, {
      version,
      key_ref: key.key_ref,
      ...sealed,
      ...(service ? { service } : {}),
    });
    return v.version;
  } catch (e) {
    sealKeys.delete(eid);
    throw e;
  }
}

/**
 * A session as the Sessions page shows it: one connection, which may use several secrets and kinds. Each used slug is
 * a secret (its project, environment and name come from the secrets already loaded) or `agent` for the agent MCP
 * endpoint. The project and environment are set when every secret it used is in the same one. The API says whether it
 * is live, ended or revoked.
 */
function toSession(s: AgentSession): seed.Session {
  const used = s.used ?? [];
  const kinds = [...new Set(used.map((u) => u.kind))];
  const secrets = used.filter((u) => u.kind !== "mcp").map((u) => seed.secrets.find((x) => x.id === u.slug));
  const places = [...new Set(secrets.map((x) => (x ? `${x.project}\u0000${x.env}` : "")))];
  const [project, env] = places.length === 1 && places[0] ? places[0].split("\u0000") : ["", ""];
  const names = [
    ...new Set([
      ...secrets.map((x) => x?.name ?? "A secret you cannot see"),
      ...(kinds.includes("mcp") ? ["Agent MCP"] : []),
    ]),
  ];
  return {
    id: s.id,
    agent: s.agent_name,
    project: project ?? "",
    env: env ?? "",
    secrets: names,
    started: secs(s.started_at),
    state: s.state !== "live" ? s.state : s.blocked ? "blocked" : "active",
    ...(s.ended_at ? { endedAt: secs(s.ended_at) } : {}),
    ...(kinds[0] ? { kind: kinds[0] } : {}),
    kinds,
    conversation: s.conversation ?? null,
    calls: s.calls ?? 0,
    ip: s.ip ?? null,
    userAgent: s.user_agent ?? null,
    lastSeen: secs(s.last_seen_at),
  };
}

/** Every audit event of the organization, newest first, read page by page. */
async function allAuditEvents(): Promise<AuditEvent[]> {
  const out: AuditEvent[] = [];
  let cursor: string | null = null;
  do {
    const page = await api!.listAuditEvents({ cursor, limit: 1000 });
    out.push(...page.items);
    cursor = page.next ?? null;
  } while (cursor);
  return out;
}

/** What a new share link says about itself: its label, how long it lives and how often it opens. */
export interface ShareInput {
  label: string;
  /** Seconds until it expires (60 to five years); null: no expiration. */
  ttl: number | null;
  /** 1 to 999; null: no view limit. */
  views: number | null;
}

const shareBody = (input: ShareInput, link: { publicKey: string; lookup: string }) => ({
  label: input.label,
  expires_in_seconds: input.ttl,
  max_views: input.views,
  lookup: link.lookup,
  link_public_key: link.publicKey,
});

/** The link that opens a share: the console's own address, with the link key after `#` so no server sees it. */
export const linkFor = (key: string) => `${location.origin}${location.pathname}#/s/${key}`;

function toShare(s: Share): seed.Share {
  const secret = s.secret_id ? seed.secrets.find((x) => x.id === s.secret_id) : undefined;
  const project = s.project_id ? [...ids.project].find(([, v]) => v === s.project_id)?.[0] : undefined;
  return {
    id: s.id,
    label: s.label,
    by: s.created_by_email ?? (s.created_by ? "A former member" : "Locksmith"),
    created: secs(s.created_at),
    expires: s.expires_at ? secs(s.expires_at) : null,
    views: s.views,
    maxViews: s.max_views ?? null,
    state: s.state as seed.Share["state"],
    ...(project ? { project } : {}),
    ...(s.kind === "secret"
      ? {
          secret: secret
            ? { project: secret.project, env: secret.env, name: secret.name }
            : {
                project: "",
                env: "",
                name: s.secret_name ?? "A secret you cannot see",
              },
          version: s.version,
        }
      : {}),
  };
}

/**
 * Whether a share link still opens, without counting a view. Only the API's `404` or a cut-off key says no: when the
 * check itself fails, the page still offers to open the link.
 */
export async function sharedLinkOpens(client: Client, key: string): Promise<boolean> {
  // 32 bytes as base64url.
  if (!/^[A-Za-z0-9_-]{43}$/.test(key)) return false;
  try {
    const { shareLookup } = await loadSealer();
    await client.checkShare(await shareLookup(key));
    return true;
  } catch (e) {
    return (e as { status?: number } | null)?.status !== 404;
  }
}

/**
 * Opens a share link (the `#/s/<key>` page). Needs no sign-in: the lookup is a hash of the key, and the key itself
 * never leaves this browser. Counts a view, so call it only when the person asks to see the value.
 */
export async function openSharedLink(
  client: Client,
  key: string,
): Promise<{
  label: string;
  value: string;
  expires: number | null;
  viewsLeft: number | null;
}> {
  const { openShare, shareLookup } = await loadSealer();
  const m = await client.openShare(await shareLookup(key));
  return {
    label: m.label,
    value: await openShare(key, m),
    expires: m.expires_at ? secs(m.expires_at) : null,
    viewsLeft: m.views_left ?? null,
  };
}

/** The changes the console can make through the API, by the names the pages use. */
export const remote = {
  /** The API gives a new project a copy of the workspace's default environments; learn their ids. */
  async createProject(name: string, description = "") {
    const pid = (await api!.createProject(description ? { name, description } : { name })).id;
    ids.project.set(name, pid);
    const envs = await api!.listEnvironments(pid);
    for (const e of envs) ids.env.set(`${name}/${e.name}`, e.id);
    return envs.map(toEnv);
  },
  async createEnv(project: string, env: string) {
    ids.env.set(`${project}/${env}`, (await api!.createEnvironment(id("project", project), { name: env })).id);
  },
  /** Tags an environment production, or takes the tag off. */
  async setProduction(project: string, env: string, production: boolean) {
    await api!.updateEnvironment(id("project", project), id("env", `${project}/${env}`), { production });
  },
  /** Sets what agents may do without asking with an environment's secrets; `null` limits takes them off. */
  async setEnvironmentLimits(project: string, env: string, limits: Limits | null, agentIdentities: boolean) {
    const now = await api!.updateEnvironment(id("project", project), id("env", `${project}/${env}`), {
      agent_limits: { limits, agent_identities: agentIdentities },
    });
    return toEnv(now).limits;
  },
  /** Which differences between a project's environments are on purpose, by environment name. */
  async comparison(project: string): Promise<seed.Comparison> {
    const { environments } = await api!.getEnvironmentComparison(id("project", project));
    const named = environments.map((e) => ({
      ...e,
      env: envName(project, e.environment_id)!,
    }));
    return {
      leftOut: named.filter((e) => !e.compared).map((e) => e.env),
      notNeeded: Object.fromEntries(named.map((e) => [e.env, e.not_needed])),
    };
  },
  /** Leaves an environment out of the comparison, or says which secrets it does without on purpose. */
  async setComparison(project: string, env: string, change: Parameters<Client["updateEnvironmentComparison"]>[2]) {
    await api!.updateEnvironmentComparison(id("project", project), id("env", `${project}/${env}`), change);
  },
  /** The workspace's list for new projects (owners and admins). Existing projects keep their environments. */
  async setDefaultEnvs(envs: seed.DefaultEnv[]) {
    await api!.setDefaultEnvironments(envs);
  },
  /** Renames one project's environment; its secrets stay in it. */
  async renameEnv(project: string, env: string, name: string) {
    const eid = id("env", `${project}/${env}`);
    await api!.updateEnvironment(id("project", project), eid, { name });
    ids.env.delete(`${project}/${env}`);
    ids.env.set(`${project}/${name}`, eid);
  },
  async deleteEnv(project: string, env: string) {
    await api!.deleteEnvironment(id("project", project), id("env", `${project}/${env}`));
    ids.env.delete(`${project}/${env}`);
  },
  /** A relay grant, unless `kind` says otherwise (a changed expiry keeps a delegate grant's mode and scope). */
  async grant(secretId: string, agent: string, expires: number | null, kind?: GrantKind) {
    const g = await api!.createGrant(id("agent", agent), {
      secret_id: secretId,
      mode: kind?.mode ?? "relay",
      ...(kind?.scope ? { scope: kind.scope } : {}),
      expires_at: iso(expires),
    });
    ids.grant.set(`${secretId}|${agent}`, g.id);
    grantKind.set(`${secretId}|${agent}`, {
      mode: g.mode ?? kind?.mode ?? "relay",
      scope: g.scope ?? kind?.scope ?? null,
    });
  },
  async revoke(secretId: string, agent: string) {
    await api!.revokeGrant(id("agent", agent), id("grant", `${secretId}|${agent}`));
    ids.grant.delete(`${secretId}|${agent}`);
    grantKind.delete(`${secretId}|${agent}`);
  },
  /** A new expiry. The API cannot change a grant, so it is revoked first: a failure in between leaves less access, never more. */
  async regrant(secretId: string, agent: string, expires: number | null) {
    const kind = grantKind.get(`${secretId}|${agent}`);
    await remote.revoke(secretId, agent);
    await remote.grant(secretId, agent, expires, kind);
  },
  /** Returns the enrollment secret. It is shown once by the caller and kept nowhere else. */
  async createAgent(
    name: string,
    description: string,
    rules: { expires?: number | null; allowedCidrs?: string[] } = {},
  ) {
    const e = await api!.createAgent({
      name,
      description,
      ...(rules.expires ? { expires_at: iso(rules.expires) } : {}),
      ...(rules.allowedCidrs?.length ? { allowed_cidrs: rules.allowedCidrs } : {}),
    });
    ids.agent.set(name, e.agent.id);
    return e.enrollment_secret;
  },
  async rotateEnrollment(name: string) {
    return (await api!.rotateEnrollment(id("agent", name))).enrollment_secret;
  },
  async deleteAgent(name: string) {
    await api!.deleteAgent(id("agent", name));
    ids.agent.delete(name);
  },
  async setTool(toolId: string, on: boolean) {
    const [layer, ...name] = toolId.split(".");
    if (layer !== "hub" && layer !== "agent") throw new Error("Local MCP tools are switched in the desktop app.");
    await api!.setMcpTool(layer, name.join("."), on);
  },
  async revokeClient(clientId: string) {
    await api!.revokeMcpClient(clientId);
  },
  /** What an authorized app may do: owners and admins only narrow someone else's. */
  async changeClientAccess(
    connection: string,
    levels: Record<string, string>,
    places: { project: string; environment: string }[],
  ) {
    await api!.updateHubConnection(connection, {
      levels: levels as never,
      places: places.map((p) => ({
        project_id: p.project,
        environment_id: p.environment,
      })),
    });
  },
  /** A new gateway binding (owners and admins); returns it as stored. */
  async bindings(): Promise<Binding[]> {
    return bindingRows(await api!.listGatewayBindings());
  },
  async createBinding(body: NewGatewayBinding) {
    return api!.createGatewayBinding(body);
  },
  /** Has the gateway sign in to a saved database once and say what its user can do. */
  testDatabase(bindingId: string): Promise<DatabaseAccount> {
    return api!.testGatewayBinding(bindingId);
  },
  async replaceBinding(id: string, body: GatewayBindingUpdate) {
    return api!.replaceGatewayBinding(id, body);
  },
  async deleteBinding(id: string) {
    await api!.deleteGatewayBinding(id);
  },
  /** MCP servers (the gateway's access model): the catalog, the org's servers, their tools, rules and a check. */
  listMcpCatalog() {
    return api!.listMcpCatalog();
  },
  listMcpRegistry(search?: string, cursor?: string) {
    return api!.listMcpRegistry(search, cursor);
  },
  listScanSources() {
    return api!.listScanSources();
  },
  createScanSource(name: string) {
    return api!.createScanSource(name);
  },
  deleteScanSource(sourceId: string) {
    return api!.deleteScanSource(sourceId);
  },
  listScanFindings(filter: FindingFilter) {
    return api!.listScanFindings(filter);
  },
  getScanFinding(findingId: string) {
    return api!.getScanFinding(findingId);
  },
  decideScanFinding(findingId: string, body: FindingDecision) {
    return api!.decideScanFinding(findingId, body);
  },
  getScanSettings() {
    return api!.getScanSettings();
  },
  setScanSettings(body: ScanSettings) {
    return api!.setScanSettings(body);
  },
  listMcpServers() {
    return api!.listMcpServers();
  },
  getMcpServer(serverId: string) {
    return api!.getMcpServer(serverId);
  },
  createMcpServer(body: NewMcpServer) {
    return api!.createMcpServer(body);
  },
  updateMcpServer(serverId: string, body: McpServerPatch) {
    return api!.updateMcpServer(serverId, body);
  },
  checkMcpServerConnection(serverId: string) {
    return api!.checkMcpServerConnection(serverId);
  },
  probeMcpServer(url: string) {
    return api!.probeMcpServer(url);
  },
  startMcpSignIn(body: NewMcpSignIn) {
    return api!.startMcpSignIn(body);
  },
  listMcpAccounts(serverId: string) {
    return api!.listMcpAccounts(serverId);
  },
  startMcpAccountSignIn(serverId: string, body: NewMcpAccountSignIn) {
    return api!.startMcpAccountSignIn(serverId, body);
  },
  updateMcpAccount(serverId: string, accountId: string, body: McpAccountPatch) {
    return api!.updateMcpAccount(serverId, accountId, body);
  },
  deleteMcpAccount(serverId: string, accountId: string) {
    return api!.deleteMcpAccount(serverId, accountId);
  },
  setMcpAgentAccount(serverId: string, agentId: string, accountId: string | null) {
    return api!.setMcpAgentAccount(serverId, agentId, accountId);
  },
  setMcpServerIcon(serverId: string, icon: string | null) {
    return api!.setMcpServerIcon(serverId, icon);
  },
  deleteMcpServer(serverId: string) {
    return api!.deleteMcpServer(serverId);
  },
  listMcpServerTools(serverId: string) {
    return api!.listMcpServerTools(serverId);
  },
  reviewMcpTool(serverId: string, tool: string, risk: McpToolRisk) {
    return api!.reviewMcpTool(serverId, tool, risk);
  },
  listMcpRules(serverId: string): Promise<McpRule[]> {
    return api!.listMcpRules(serverId);
  },
  createMcpRule(serverId: string, body: NewMcpRule) {
    return api!.createMcpRule(serverId, body);
  },
  deleteMcpRule(serverId: string, ruleId: string) {
    return api!.deleteMcpRule(serverId, ruleId);
  },
  previewMcpAccess(serverId: string, body: McpAccessPreviewRequest) {
    return api!.previewMcpAccess(serverId, body);
  },
  /** One agent on every server: what it sees there, and what each tool would get now. */
  getAgentMcpAccess(agentId: string) {
    return api!.getAgentMcpAccess(agentId);
  },
  /** Agents by servers: how many tools each agent gets on each server (all of it, a project's, or the caller's). */
  getMcpAccessMap(scope?: McpAccessScope) {
    return api!.getMcpAccessMap(scope);
  },
  /** One page of the gateway's MCP tool calls (and their outcomes) matching `filter`, newest first, as the API lists them. */
  mcpCallEvents(filter: AuditFilter, cursor: string | null) {
    return api!.listAuditEvents({
      cursor,
      limit: 100,
      filter: {
        ...filter,
        kind: ["mcp.upstream_call", "mcp.upstream_outcome"],
      },
    });
  },
  /** The rules on any server that name a project, or the caller (as themself, a group of theirs or their agent). */
  listMcpRulesNaming(scope: McpAccessScope) {
    return api!.listMcpRulesNaming(scope);
  },
  /** Creates a workspace owned by the signed-in user, and opens it. */
  async createOrg(name: string) {
    const { id } = await api!.createOrg(name);
    rememberOrg(id);
    makeDefault(id);
    reopen();
  },
  async renameOrg(name: string) {
    await api!.renameOrg(currentOrg, name);
  },
  /** A project's picture as an image data URL, or null to remove it (project admins). */
  async setProjectAvatar(project: string, avatar: string | null) {
    await api!.setProjectAvatar(id("project", project), avatar);
  },
  /** The signed-in user's display name, or null to use the name from their sign-in again. Email cannot change. */
  async setDisplayName(name: string | null) {
    return (await api!.setDisplayName(name)).display_name;
  },
  /** The signed-in user's picture as an image data URL, or null to remove it. */
  async setMyAvatar(avatar: string | null) {
    return (await api!.setMyAvatar(avatar)).avatar;
  },
  /** The workspace's icon as an image data URL, or null to remove it (owners and admins). */
  async setIcon(icon: string | null) {
    await api!.setOrgIcon(icon);
  },
  /** Deletes the workspace the console is showing, then opens another. An owner can restore it for 30 days. */
  async deleteOrg() {
    await api!.deleteOrg(currentOrg);
    try {
      localStorage.removeItem(ORG_KEY);
    } catch {
      // Storage can be blocked; the deleted id then simply matches nothing next time.
    }
    reopen();
  },
  /**
   * Returns the invite's token, shown once in a link and kept nowhere else, and whether the server also emailed the
   * link (a self-hosted install that sends email).
   */
  async invite(email: string, role: string, access?: { groups: string[]; projects: InviteProjectPick[] }) {
    const body =
      access && (access.groups.length || access.projects.length)
        ? {
            groups: access.groups,
            projects: access.projects.map((p) => ({
              project_id: id("project", p.project),
              role: p.role.toLowerCase() as "admin" | "developer" | "viewer",
            })),
          }
        : undefined;
    const made = await withFreshCode(() =>
      body ? api!.createInvite(email, orgRole(role), body) : api!.createInvite(email, orgRole(role)),
    );
    ids.invite.set(email, made.invite.id);
    return { token: made.token, emailed: made.emailed };
  },
  /** Users to invite whose name or email contains `text`. */
  async findInviteCandidates(text: string) {
    return api!.findInviteCandidates(text);
  },
  async cancelInvite(email: string) {
    await api!.revokeInvite(id("invite", email));
    ids.invite.delete(email);
  },
  async setRole(email: string, role: string) {
    await withFreshCode(() => api!.setMemberRole(id("member", email), orgRole(role)));
  },
  /** Blocks every agent the person connected, and any they connect while it lasts; answers when the block ends. */
  async blockMemberAgents(email: string, end: { until: string } | { duration: "indefinite" }) {
    return api!.blockMemberAgents(id("member", email), end);
  },
  async unblockMemberAgents(email: string) {
    return api!.unblockMemberAgents(id("member", email));
  },
  async removeMember(email: string) {
    await api!.removeMember(id("member", email));
    ids.member.delete(email);
  },
  /** A workload identity: a CI job or cluster workload that signs in as `agent` with its own platform token. */
  async addMachine(f: Omit<WorkloadForm, "agentId"> & { agent: string }) {
    const { agent, ...form } = f;
    const made = await api!.createWorkloadIdentity(buildWorkloadIdentity({ ...form, agentId: id("agent", agent) }));
    ids.machine.set(made.name, made.id);
    identities = [...identities, made];
    return made;
  },
  /**
   * A trusted agent platform. Each `access` item is a project name, or "project/environment" for one environment.
   * Its agents become agents of their own when they first sign in, starting with that access.
   */
  async addPlatform(f: { name: string; issuer: string; workspace?: string; organization?: string; access: string[] }) {
    const made = await api!.createWorkloadIdentity(
      buildAgentPlatform({
        name: f.name,
        issuer: f.issuer,
        workspace: f.workspace,
        organization: f.organization,
        access: f.access.map((a) => {
          const [project, ...env] = a.split("/");
          return env.length
            ? {
                projectId: id("project", project!),
                environmentId: id("env", a),
              }
            : { projectId: id("project", project!) };
        }),
      }),
    );
    ids.machine.set(made.name, made.id);
    identities = [...identities, made];
    return made;
  },
  async revokeMachine(name: string) {
    await api!.deleteWorkloadIdentity(id("machine", name));
    ids.machine.delete(name);
    identities = identities.filter((w) => w.name !== name);
  },
  /** Renames a project; the console then knows its ids, and its environments', by the new name. */
  async renameProject(project: string, name: string, description?: string) {
    const pid = id("project", project);
    await api!.updateProject(pid, description === undefined ? { name } : { name, description });
    ids.project.delete(project);
    ids.project.set(name, pid);
    const moved = [...ids.env].filter(([k]) => k.startsWith(`${project}/`));
    for (const [k, v] of moved) {
      ids.env.delete(k);
      ids.env.set(`${name}/${k.slice(project.length + 1)}`, v);
    }
  },
  /** Saves a project's description; also a new name (the ids then follow it, see `renameProject`). */
  async saveProject(project: string, change: { name?: string; description?: string }) {
    if (change.name === undefined) return void (await api!.updateProject(id("project", project), change));
    await remote.renameProject(project, change.name, change.description);
  },
  /** The control plane deletes the project's environments, secrets and grants with it. */
  async deleteProject(project: string) {
    await api!.deleteProject(id("project", project));
    ids.project.delete(project);
    for (const k of ids.env.keys()) if (k.startsWith(`${project}/`)) ids.env.delete(k);
  },
  /**
   * A new secret with its first version. The value is sealed in this browser to the environment's key, after that
   * key's signature checks out against the pinned signer, so the API only ever receives ciphertext. The secret's id
   * is part of what is sealed, so its metadata is created first; if sealing or the write then fails, it is deleted
   * again so no empty secret is left behind. Where changes need approval the write is refused but kept, and the secret
   * stays in the list without a value. Returns the new secret's id.
   */
  async addSecret(project: string, env: string, name: string, value: string) {
    const pid = id("project", project);
    const eid = id("env", `${project}/${env}`);
    pinnedSealKey();
    // The secret's metadata, the seal key and the sealer load at the same time; the sealed write needs all three.
    void loadSealer().catch(() => undefined);
    void sealKey(pid, eid).catch(() => undefined);
    const s = await api!.createSecret(pid, eid, { name });
    // The ledger names secrets from this list (refName), so a new one joins it at once, not at the next sign-in.
    const list = (version: number) =>
      seed.secrets.unshift({
        id: s.id,
        project,
        env,
        name,
        version,
        updated: Math.floor(Date.now() / 1000),
        lastUsed: null,
        grants: [],
      });
    try {
      await writeSealed(pid, eid, s.id, s.seal_ref, 1, value);
    } catch (e) {
      // The value was kept and waits for approval: the name stays, with no value until it is approved.
      if (waitsForApproval(e)) {
        list(0);
        throw e;
      }
      // Remove the empty secret again. If that fails too, say so: the person must delete it before trying the name again.
      const left = await api!.deleteSecret(pid, eid, s.id).then(
        () => false,
        () => true,
      );
      if (left)
        throw new Error(
          `${e instanceof Error ? e.message : "Saving the value failed."} The empty secret ${name} could not be removed: delete it, then add it again.`,
          { cause: e },
        );
      throw e;
    }
    list(1);
    return s.id;
  },
  /**
   * An SSH server agents log in to: its private key as a secret, sealed in this browser, and the binding that says which
   * server and user it is for. Without the binding the key would be of no use, so it is deleted again if that fails.
   * `waits`: changes need approval here, so the key has no value until someone approves it.
   */
  async addWithBinding(project: string, env: string, name: string, file: string, binding: NewGatewayBinding) {
    let waits = false;
    let secretId: string | undefined;
    try {
      secretId = await remote.addSecret(project, env, name, file);
    } catch (e) {
      secretId = seed.secrets.find((s) => s.project === project && s.env === env && s.name === name)?.id;
      if (!waitsForApproval(e) || !secretId) throw e;
      waits = true;
    }
    try {
      const spec = { ...binding.spec, secret_id: secretId };
      return {
        id: secretId,
        waits,
        binding: await api!.createGatewayBinding({ ...binding, spec }),
      };
    } catch (e) {
      const left = await api!.deleteSecret(id("project", project), id("env", `${project}/${env}`), secretId).then(
        () => false,
        () => true,
      );
      // The key is still stored: it stays in the list, and the user must delete it before trying the name again.
      if (left)
        throw new Error(
          `${e instanceof Error ? e.message : "Saving the server failed."} The secret ${name} with its key could not be removed: delete it, then add the server again.`,
          { cause: e },
        );
      seed.secrets.splice(0, seed.secrets.length, ...seed.secrets.filter((s) => s.id !== secretId));
      throw e;
    }
  },
  /** A cloud role: a secret with no value. Returns its id, which is also the external ID its role requires. */
  async addCloudRole(project: string, env: string, name: string) {
    const s = await api!.createSecret(id("project", project), id("env", `${project}/${env}`), {
      name,
      cloud_role: true,
    });
    seed.secrets.unshift({
      id: s.id,
      project,
      env,
      name,
      version: 0,
      updated: Math.floor(Date.now() / 1000),
      lastUsed: null,
      cloudRole: true,
      grants: [],
    });
    return s.id;
  },
  /** What the AWS role behind a cloud role must trust. */
  secretAwsRole(project: string, env: string, secretId: string): Promise<AwsRoleSetup> {
    return api!.getSecretAwsRole(id("project", project), id("env", `${project}/${env}`), secretId);
  },
  /** Has the gateway sign in to the AWS role once, for a cloud role. Returns the account it reached. */
  async testAwsRole(project: string, env: string, secretId: string, roleArn: string, region: string) {
    const role = { role_arn: roleArn, region };
    const at = [id("project", project), id("env", `${project}/${env}`), secretId] as const;
    return (await api!.testSecretAwsRole(...at, role)).account_id;
  },
  /** What a Google Cloud project must trust to let agents in with a cloud role. */
  secretGcpAccess(project: string, env: string, secretId: string): Promise<GcpAccessSetup> {
    return api!.getSecretGcpAccess(id("project", project), id("env", `${project}/${env}`), secretId);
  },
  /** Has the gateway sign in to Google Cloud once, for a cloud role. Returns the number of the project it reached. */
  async testGcpAccess(project: string, env: string, secretId: string, provider: string, account: string) {
    const access = {
      provider,
      ...(account ? { service_account: account } : {}),
    };
    const at = [id("project", project), id("env", `${project}/${env}`), secretId] as const;
    return (await api!.testSecretGcpAccess(...at, access)).project_number;
  },
  /** The next version of a secret, sealed in this browser the same way. Returns its number. */
  async newVersion(project: string, env: string, secretId: string, current: number, value: string) {
    const pid = id("project", project);
    const eid = id("env", `${project}/${env}`);
    const { seal_ref } = await api!.getSecret(pid, eid, secretId);
    return writeSealed(pid, eid, secretId, seal_ref, current + 1, value);
  },
  /** Brings back an older version's value as a new version. Returns the new version's number. */
  async restoreVersion(project: string, env: string, secretId: string, version: number) {
    const v = await api!.restoreSecretVersion(
      id("project", project),
      id("env", `${project}/${env}`),
      secretId,
      version,
    );
    return v.version;
  },
  /** A secret's versions, newest first, with when each was written. Never a value. */
  async versions(project: string, env: string, secretId: string): Promise<{ version: number; at: number }[]> {
    const list = await api!.listSecretVersions(id("project", project), id("env", `${project}/${env}`), secretId);
    return list.map((v) => ({ version: v.version, at: secs(v.created_at) })).reverse();
  },
  /** The systems Locksmith can sync to. */
  listIntegrationProviders(): Promise<IntegrationProvider[]> {
    return api!.listIntegrationProviders();
  },
  /** A project's connections; secret sign-in fields name secrets by id. */
  listConnections(project: string): Promise<Connection[]> {
    return api!.listConnections(id("project", project));
  },
  /** Every connection of the workspace, with a project or without (owners and admins). */
  listWorkspaceConnections(): Promise<Connection[]> {
    return api!.listWorkspaceConnections();
  },
  /** `project` is null for a global connection, which every project may use (owners and admins). */
  createConnection(project: string | null, body: Omit<NewConnection, "project_id">): Promise<Connection> {
    return api!.createConnection(project === null ? body : { ...body, project_id: id("project", project) });
  },
  /**
   * Seals a token typed in a connect dialog in this browser and stores it, for one project's connections or (null) a
   * global one. Returns the ref a connection's secret sign-in field names it with (`{ credential_ref }`). It is sealed
   * like a secret's first version, to the workspace's own key and never an environment's, and bound to a fresh ref, so
   * only the gateway opens it.
   */
  async sealConnectionToken(project: string | null, value: string): Promise<string> {
    const verifyingKey = pinnedSealKey();
    const pid = project === null ? null : id("project", project);
    const [{ sealValue, newBindRef }, key] = await Promise.all([
      loadSealer(),
      pid === null ? api!.getWorkspaceSealKey() : api!.getProjectIntegrationSealKey(pid),
    ]);
    // The key's signature covers both refs: the workspace's own key names the workspace twice, never an environment.
    if (key.environment_ref !== key.org_ref) throw new Error("This is not the workspace's seal key.");
    const credentialRef = newBindRef();
    const sealed = await sealValue({
      value,
      verifyingKey,
      key,
      environmentId: key.environment_id,
      secretRef: credentialRef,
      version: 1,
    });
    const body = {
      credential_ref: credentialRef,
      key_ref: key.key_ref,
      ...sealed,
    };
    return pid === null ? api!.createWorkspaceIntegrationCredential(body) : api!.createIntegrationCredential(pid, body);
  },
  /**
   * The hash of the workspace's seal key, which a scan workflow names so its job seals found keys to that key and to no
   * other. Rejects when the key is not the workspace's or the pinned signer did not sign it.
   */
  async scanSealKeyDigest(): Promise<string> {
    const verifyingKey = pinnedSealKey();
    const [{ sealKeyDigest }, key] = await Promise.all([loadSealer(), api!.getWorkspaceSealKey()]);
    if (key.environment_ref !== key.org_ref) throw new Error("This is not the workspace's seal key.");
    return sealKeyDigest(verifyingKey, key);
  },
  /** The providers a connection can sign in to with OAuth here (an OAuth app is set up on the gateway). */
  listOAuthApps(): Promise<string[]> {
    return api!.listOAuthApps();
  },
  /**
   * Starts an OAuth sign-in for a connection of this project (null: of the workspace). The gateway seals the token set
   * it gets to the same key a typed token is sealed to, so the API and this browser never see it.
   */
  async startOAuthSignIn(project: string | null, provider: string): Promise<OAuthFlowStarted> {
    return project === null
      ? api!.startWorkspaceOAuthFlow(provider)
      : api!.startOAuthFlow(id("project", project), provider);
  },
  /** How an OAuth sign-in this user started went. */
  oauthSignIn(flowId: string): Promise<OAuthFlow> {
    return api!.getOAuthFlow(flowId);
  },
  /** What a role for an AWS connection must trust, and the template that makes it. */
  awsRole(): Promise<AwsRoleSetup> {
    return api!.getAwsRole();
  },
  /** What a service account for a Google Cloud connection must be named, and whom it must trust. */
  gcpServiceAccount(): Promise<GcpServiceAccountSetup> {
    return api!.getGcpServiceAccount();
  },
  /** The install's GitHub App (owners and admins). */
  githubApp(): Promise<GithubAppStatus> {
    return api!.getGithubApp();
  },
  /** Start making the install's own GitHub App. */
  startGithubAppSetup(organization?: string): Promise<GithubAppSetupStarted> {
    return api!.startGithubAppSetup(organization);
  },
  /** Save a connection's settings again: an owner's or admin's save lets its syncs reach the install's internal hosts. */
  updateConnection(connectionId: string, body: ConnectionUpdate): Promise<Connection> {
    return api!.updateConnection(connectionId, body);
  },
  deleteConnection(connectionId: string): Promise<void> {
    return api!.deleteConnection(connectionId);
  },
  /**
   * Shares a connection with these projects (by the console's names), in place of the ones it had. `keep` are API ids
   * it stays shared with as they are: projects this console does not know by name.
   */
  shareConnection(
    connectionId: string,
    projects: string[],
    keep: string[] = [],
    allProjects?: boolean,
  ): Promise<Connection> {
    return api!.shareConnection(connectionId, [...keep, ...projects.map((p) => id("project", p))], allProjects);
  },
  /** Check now: signs in with the saved connection and returns it with its new status. */
  checkConnection(connectionId: string): Promise<Connection> {
    return api!.checkConnection(connectionId);
  },
  /** A picker's choices for a sync's target field, listed through the connection. */
  connectionOptions(connectionId: string, field: string, repository?: string): Promise<ConnectionChoice[]> {
    return api!.connectionOptions(connectionId, field, repository);
  },
  /** A project's Kubernetes clusters, each with its environment's name. */
  async listClusters(project: string): Promise<LiveCluster[]> {
    return (await api!.listKubernetesClusters(id("project", project))).map((k) => ({
      ...k,
      env: envName(project, k.environment_id) ?? "",
    }));
  },
  /**
   * Adds a cluster that pulls an environment. Its token is made here and returned once: the API gets a hash to find
   * the cluster by and the public half of its key, and nothing keeps the token.
   */
  async addCluster(
    project: string,
    env: string,
    name: string,
  ): Promise<{ cluster: LiveCluster; token: string; url: string }> {
    const { newShareLink } = await loadSealer();
    const { key, publicKey, lookup } = await newShareLink();
    const cluster = await api!.createKubernetesCluster({
      project_id: id("project", project),
      environment_id: id("env", `${project}/${env}`),
      name,
      lookup,
      public_key: publicKey,
    });
    return {
      cluster: { ...cluster, env },
      token: `lskc_${key}`,
      url: agentAddresses().controlPlane,
    };
  },
  removeCluster(clusterId: string): Promise<void> {
    return api!.removeKubernetesCluster(clusterId);
  },
  serviceAccounts(): Promise<ServiceAccount[]> {
    return api!.listServiceAccounts();
  },
  createServiceAccount(name: string): Promise<ServiceAccount> {
    return api!.createServiceAccount(name);
  },
  renameServiceAccount(accountId: string, name: string): Promise<ServiceAccount> {
    return api!.renameServiceAccount(accountId, name);
  },
  pauseServiceAccount(accountId: string, paused: boolean): Promise<ServiceAccount> {
    return api!.setServiceAccountPaused(accountId, paused);
  },
  deleteServiceAccount(accountId: string): Promise<void> {
    return api!.deleteServiceAccount(accountId);
  },
  serviceAccountTrusts(accountId: string): Promise<ServiceAccountTrust[]> {
    return api!.listServiceAccountTrusts(accountId);
  },
  /** The API wants a code entered in the last few minutes: whoever it lets in reads what the account was given. */
  addServiceAccountTrust(accountId: string, trusted: Trusted): Promise<ServiceAccountTrust> {
    return withFreshCode(() => api!.createServiceAccountTrust(accountId, trusted));
  },
  removeServiceAccountTrust(accountId: string, trustId: string): Promise<void> {
    return api!.deleteServiceAccountTrust(accountId, trustId);
  },
  /** What a service account may read, by the names the console shows. */
  async serviceAccountAccess(accountId: string): Promise<AccountAccess[]> {
    return (await api!.listServiceAccountGrants(accountId)).map(toAccountAccess);
  },
  /** The API wants a code entered in the last few minutes: it lets something read values. */
  async giveServiceAccountAccess(accountId: string, give: GiveAccountAccess): Promise<AccountAccess> {
    return toAccountAccess(
      await withFreshCode(() =>
        api!.giveServiceAccountGrant(accountId, {
          project_id: id("project", give.project),
          environment_id: id("env", `${give.project}/${give.env}`),
          secret_id: give.secretId,
          includes_restricted: give.includesRestricted,
          expires_at: give.expiresAt,
        }),
      ),
    );
  },
  removeServiceAccountAccess(accountId: string, accessId: string): Promise<void> {
    return api!.removeServiceAccountGrant(accountId, accessId);
  },
  /** A project's syncs, each with its environment's name. */
  async listSyncs(project: string): Promise<(Sync & { env: string })[]> {
    return (await api!.listSyncs(id("project", project))).map((y) => ({
      ...y,
      env: envName(project, y.environment_id) ?? "",
    }));
  },
  async createSync(
    project: string,
    env: string,
    body: Omit<NewSync, "project_id" | "environment_id">,
  ): Promise<Sync & { env: string }> {
    const y = await api!.createSync({
      ...body,
      project_id: id("project", project),
      environment_id: id("env", `${project}/${env}`),
    });
    return { ...y, env };
  },
  async runSync(project: string, syncId: string): Promise<Sync & { env: string }> {
    const y = await api!.runSync(syncId);
    return { ...y, env: envName(project, y.environment_id) ?? "" };
  },
  /** Turn a sync's automatic runs on or off. */
  async setAutoSync(project: string, syncId: string, on: boolean): Promise<Sync & { env: string }> {
    const y = await api!.updateSync(syncId, { auto_sync: on });
    return { ...y, env: envName(project, y.environment_id) ?? "" };
  },
  deleteSync(syncId: string, removeKeys?: boolean): Promise<void> {
    return api!.deleteSync(syncId, removeKeys);
  },
  /** Copy the keys a sync's place in the other system holds into its environment. */
  importSync(syncId: string, overwrite: boolean) {
    return api!.importSync(syncId, overwrite);
  },
  /**
   * KMS keys, each with its project's name: of one project, or of every project the console knows. A project the
   * viewer may not read (403) is left out; when every project refuses, the refusal is the answer.
   */
  async listKmsKeys(project?: string): Promise<(KmsKey & { project: string })[]> {
    const names = (project ? [project] : [...ids.project.keys()]).filter((name) => !opensByGrantOnly(name));
    const lists = await Promise.allSettled(
      names.map(async (name) =>
        (await api!.listKmsKeys(id("project", name))).map((k) => ({
          ...k,
          project: name,
        })),
      ),
    );
    const refused = lists.find(
      (r): r is PromiseRejectedResult => r.status === "rejected" && (r.reason as { status?: number })?.status !== 403,
    );
    if (refused) throw refused.reason;
    const read = lists.filter((r) => r.status === "fulfilled");
    if (names.length > 0 && read.length === 0) throw (lists[0] as PromiseRejectedResult).reason;
    return read.flatMap((r) => r.value).sort((a, b) => a.name.localeCompare(b.name));
  },
  async createKmsKey(
    project: string,
    body: {
      name: string;
      description?: string;
      spec: string;
      rotation_days?: number | null;
    },
  ): Promise<KmsKey & { project: string }> {
    return {
      ...(await api!.createKmsKey({
        ...body,
        project_id: id("project", project),
      })),
      project,
    };
  },
  getKmsKey(keyId: string): Promise<KmsKey> {
    return api!.getKmsKey(keyId);
  },
  updateKmsKey(keyId: string, body: KmsKeyUpdate): Promise<KmsKey> {
    return api!.updateKmsKey(keyId, body);
  },
  rotateKmsKey(keyId: string): Promise<KmsKey> {
    return api!.rotateKmsKey(keyId);
  },
  /** What a new key and a deletion start with (`rotation_days` null: manual only). */
  kmsDefaults(): Promise<KmsDefaults> {
    return api!.getKmsDefaults();
  },
  /** Owners and admins: `rotation_days` 0 makes new keys manual only. */
  setKmsDefaults(body: { rotation_days?: number; deletion_days?: number }): Promise<KmsDefaults> {
    return api!.setKmsDefaults(body);
  },
  scheduleKmsKeyDeletion(keyId: string, waitingDays?: number): Promise<KmsKey> {
    return api!.scheduleKmsKeyDeletion(keyId, waitingDays);
  },
  cancelKmsKeyDeletion(keyId: string): Promise<KmsKey> {
    return api!.cancelKmsKeyDeletion(keyId);
  },
  /** The public half of a signing key's version (the current one when left out), standard base64. */
  kmsPublicKey(keyId: string, version?: number): Promise<KmsPublicKey> {
    return api!.getKmsPublicKey(keyId, version);
  },
  /** How the audit log names these agents, for its actor filter (which takes 50 at most). */
  agentRefs(names: string[]): string[] {
    return names.flatMap((n) => (ids.agent.has(n) ? [`agent:${ids.agent.get(n)}`] : [])).slice(0, 50);
  },
  listKmsKeyVersions(keyId: string): Promise<KmsKeyVersion[]> {
    return api!.listKmsKeyVersions(keyId);
  },
  /** A key's grants, each with its agent's name as the console knows it. */
  async listKmsGrants(keyId: string): Promise<(KmsGrant & { agent: string })[]> {
    return (await api!.listKmsGrants(keyId)).map((g) => ({
      ...g,
      agent: agentNameOf(g.agent_id),
    }));
  },
  async giveKmsGrant(keyId: string, agent: string, operations: string[]): Promise<KmsGrant & { agent: string }> {
    return {
      ...(await api!.createKmsGrant(keyId, {
        agent_id: id("agent", agent),
        operations,
      })),
      agent,
    };
  },
  async changeKmsGrant(keyId: string, grantId: string, operations: string[]): Promise<KmsGrant & { agent: string }> {
    const g = await api!.updateKmsGrant(keyId, grantId, { operations });
    return { ...g, agent: agentNameOf(g.agent_id) };
  },
  removeKmsGrant(keyId: string, grantId: string): Promise<void> {
    return api!.deleteKmsGrant(keyId, grantId);
  },
  /** One page of the ledger's KMS events (keys, grants and every use), newest first, and where the next page starts. */
  async kmsEvents(cursor: string | null, kind: string[] = ["kms.*"]) {
    const page = await api!.listAuditEvents({
      cursor,
      limit: 100,
      filter: { kind },
    });
    return { events: page.items, next: page.next ?? null };
  },
  /** What the plan allows of the KMS and what the workspace uses this month. Null limits are unlimited. */
  async kmsUsage() {
    const e = await api!.entitlements();
    return {
      keys: e.usage.kms_keys,
      keysLimit: e.limits.kms_keys,
      operations: e.usage.kms_operations_this_month,
      operationsLimit: e.limits.kms_operations_per_month,
    };
  },
  /**
   * Share links: every one for owners and admins, a project's for its admins, the viewer's own for anyone else; with
   * `project`, only that project's. Never a link or a value.
   */
  async listShares(project?: string): Promise<seed.Share[]> {
    return (await api!.listShares(project ? id("project", project) : undefined)).map(toShare);
  },
  /**
   * A share link for a pasted value: a fresh link key is made here, the value is sealed to it in this browser, and the
   * API gets the sealed value, the key's public half and a lookup hash. Returns the link, which holds the key after
   * `#` and is shown once: nothing keeps it.
   */
  async shareValue(
    input: ShareInput & { value: string; project?: string },
  ): Promise<{ share: seed.Share; link: string }> {
    const { newShareLink, newBindRef, sealShare } = await loadSealer();
    const link = await newShareLink();
    const bind = newBindRef();
    const pasted = {
      bind_ref: bind,
      ...(await sealShare({
        value: input.value,
        link,
        orgRef: currentOrgRef,
        bindRef: bind,
      })),
      // Made on a project's page: listed there.
      ...(input.project ? { project_id: id("project", input.project) } : {}),
    };
    const share = await api!.createShare({ ...shareBody(input, link), pasted });
    return { share: toShare(share), link: linkFor(link.key) };
  },
  /**
   * A share link for a saved secret's current version. The value never comes to this browser: the gateway seals the
   * version's data key to the link key made here. A production secret needs `confirmProduction`.
   */
  async shareSecret(
    input: ShareInput & {
      secretId: string;
      project: string;
      env: string;
      confirmProduction: boolean;
    },
  ): Promise<{ share: seed.Share; link: string }> {
    const { newShareLink } = await loadSealer();
    const link = await newShareLink();
    const share = await api!.createShare({
      ...shareBody(input, link),
      secret: {
        project_id: id("project", input.project),
        environment_id: id("env", `${input.project}/${input.env}`),
        secret_id: input.secretId,
        confirm_production: input.confirmProduction,
      },
    });
    return { share: toShare(share), link: linkFor(link.key) };
  },
  async revokeShare(shareId: string) {
    await api!.revokeShare(shareId);
  },
  /** What would stop working, or go with it, if the secret were deleted. */
  async secretUsages(project: string, env: string, secretId: string) {
    return api!.listSecretUsages(id("project", project), id("env", `${project}/${env}`), secretId);
  },
  /** The control plane keeps a deleted secret until the retention purge; no read returns it again. */
  async deleteSecret(project: string, env: string, secretId: string) {
    await api!.deleteSecret(id("project", project), id("env", `${project}/${env}`), secretId);
    for (const k of ids.grant.keys()) if (k.startsWith(`${secretId}|`)) ids.grant.delete(k);
  },
  /** One page of the audit events that match `filter`, newest first, and where the next page starts. */
  async auditPage(filter: AuditFilter, cursor: string | null) {
    const page = await api!.listAuditEvents({ cursor, limit: 100, filter });
    return { events: page.items.map(toEvent), next: page.next ?? null };
  },
  /** One page of the server's recent log events (Diagnostics), newest first. */
  async diagnosticLogs(filter: DiagnosticLogFilter, cursor: string | null, limit = 50) {
    return api!.listDiagnosticLogs({ cursor, limit, filter });
  },
  /** The server's recent log events the filter finds, as a file to save; the server records the export. */
  async exportDiagnosticLogs(format: DiagnosticExportFormat, filter: DiagnosticLogFilter) {
    return api!.exportDiagnosticLogs(format, filter);
  },
  /** Appends the next page of older audit events to the list. */
  async olderEvents() {
    const page = await api!.listAuditEvents({ cursor: older, limit: 100 });
    seed.events.push(...page.items.map(toEvent));
    older = page.next ?? null;
  },
  /** The whole ledger as an export file (every page, oldest first) with the newest signed checkpoint. */
  async exportAudit() {
    const [status, events] = await Promise.all([api!.auditStatus(), allAuditEvents()]);
    return buildAuditExport(currentOrg, events, status, new Date());
  },
  /**
   * One user's page: their groups and the projects they can open, with their role on each, as the API enforces it
   * for them. Owners and admins read anyone's; a member reads only their own (anyone else's is an error).
   */
  async member(userId: string): Promise<{ groups: string[]; projects: seed.UserProject[] }> {
    const m = await api!.getMember(userId);
    return {
      groups: m.groups.map((g) => g.name),
      projects: m.projects.map((p) => ({
        name: p.name,
        role: p.role ? cap(p.role) : null,
        granted: p.granted,
      })),
    };
  },
  /** One session at any age (the session page). A session the reader may not see is an error. */
  async session(id: string): Promise<seed.Session> {
    return toSession(await api!.getAgentSession(id));
  },
  /** One page of what the agent did in the session (its gateway events) matching `filter`, newest first. */
  async sessionActions(id: string, filter: AuditFilter, cursor: string | null) {
    const page = await api!.listAuditEvents({
      cursor,
      limit: 100,
      filter: { ...filter, session: [id] },
    });
    return { actions: page.items.map(toAction), next: page.next ?? null };
  },
  /** One page of the agents' database sessions (opened, closed and refused), newest first. */
  async databaseSessionEvents(cursor: string | null) {
    const page = await api!.listAuditEvents({
      cursor,
      limit: 100,
      filter: { kind: ["db.session.*"] },
    });
    return { events: page.items, next: page.next ?? null };
  },
  /** The agent sessions of the last day (live ones first on the page), as the gateway last reported them. */
  async sessions(): Promise<seed.Session[]> {
    return (await api!.listAgentSessions()).map(toSession);
  },
  /** Revokes the sessions' tokens (the gateway refuses them within 10 seconds), then reads the sessions again. */
  async revokeSessions(ids: string[], all: boolean): Promise<seed.Session[]> {
    if (all) await api!.revokeAllAgentSessions();
    else for (const id of ids) await api!.revokeAgentSession(id);
    return remote.sessions();
  },
  /** Blocks an agent until a time or until unblocked; answers when the block ends. */
  async blockAgent(name: string, end: { until: string } | { duration: "indefinite" }) {
    return api!.blockAgent(id("agent", name), end);
  },
  /** Puts limits on what an agent may call, or takes them off with `null`; answers the limits now on it. */
  async setAgentLimits(name: string, limits: Limits | null) {
    return (await api!.setAgentLimits(id("agent", name), limits)).limits;
  },
  /** Lets an agent's held call through, once, or calls to its method, host and path for a while. */
  async approveAgentApproval(
    id: string,
    choice: { scope: "call" } | { scope: "rule"; minutes: number },
    note?: string,
  ) {
    return api!.approveAgentApproval(id, choice, note);
  },
  /** Refuses an agent's held call. */
  async denyAgentApproval(id: string, note?: string) {
    return api!.denyAgentApproval(id, note);
  },
  /** Requests for access (Approvals): what the viewer asks for, sends on, answers, takes back and ends. */
  async getAccessRequest(id: string) {
    return api!.getAccessRequest(id);
  },
  async askForAccess(request: NewAccessRequest) {
    return api!.askForAccess(request);
  },
  async sendAccessRequest(id: string) {
    return api!.sendAccessRequest(id);
  },
  async answerAccessRequest(id: string, answer: AccessAnswer) {
    return api!.answerAccessRequest(id, answer);
  },
  async withdrawAccessRequest(id: string) {
    return api!.withdrawAccessRequest(id);
  },
  async askForMoreTime(id: string, more: { minutes: number; reason: string }) {
    return api!.askForMoreTime(id, more);
  },
  async endRequestedAccess(id: string) {
    return api!.endRequestedAccess(id);
  },
  /** Ends an agent's block now. */
  async unblockAgent(name: string) {
    return api!.unblockAgent(id("agent", name));
  },
  /** Turns a built-in policy on or off for the workspace (owners); answers the state the API keeps. */
  async setPolicy(key: seed.PolicyState["policy"], enabled: boolean) {
    const p = await api!.setPolicy(key, enabled);
    const at = seed.policies.items.find((x) => x.policy === p.policy);
    if (at) at.enabled = p.enabled;
    return p.enabled;
  },
  /** Who holds production access on a project beyond its managers, and whether the viewer may change it. */
  async productionAccess(project: string): Promise<{ canManage: boolean; items: seed.ProductionGrant[] }> {
    if (opensByGrantOnly(project)) return { canManage: false, items: [] };
    const list = await api!.listProductionAccess(id("project", project));
    return {
      canManage: list.can_manage,
      items: list.items.map((a) => ({
        id: a.id,
        who: a.user_id ? refName(`user:${a.user_id}`) : (a.group_id ?? ""),
        group: !a.user_id,
        expires: a.expires_at ? secs(a.expires_at) : null,
        reason: a.reason,
      })),
    };
  },
  /** Gives a member production access on a project, then reads the list again. */
  async giveProductionAccess(project: string, email: string) {
    await api!.giveProductionAccess(id("project", project), {
      user_id: id("member", email),
    });
    return remote.productionAccess(project);
  },
  async removeProductionAccess(project: string, accessId: string) {
    await api!.removeProductionAccess(id("project", project), accessId);
    return remote.productionAccess(project);
  },
  /** Gives a member one key (`secretId`) or every secret of the environment (`null`), PK-1. */
  async giveAccess(
    email: string,
    project: string,
    env: string,
    secretId: string | null,
    canWrite: boolean,
    expires: number | null,
  ): Promise<seed.PersonGrant> {
    const g = await api!.giveAccessGrant({
      user_id: id("member", email),
      project_id: id("project", project),
      environment_id: id("env", `${project}/${env}`),
      secret_id: secretId,
      can_write: canWrite,
      expires_at: iso(expires),
    });
    return toPersonGrant(g);
  },
  /** Renews a person's grant from now, or changes whether it writes. */
  async changeAccess(grantId: string, change: { expires?: number | null; canWrite?: boolean }) {
    return toPersonGrant(
      await api!.changeAccessGrant(grantId, {
        ...("expires" in change ? { expires_at: iso(change.expires ?? null) } : {}),
        ...(change.canWrite !== undefined ? { can_write: change.canWrite } : {}),
      }),
    );
  },
  async removeAccess(grantId: string) {
    await api!.removeAccessGrant(grantId);
  },
  /**
   * Gives every user and agent every target, in one call: a key (`secret`), a whole environment (`env` only) or a
   * whole project (neither). All or nothing. Returns what the API made, as the Grants page keeps it.
   */
  async giveMany(input: {
    users: string[];
    agents: string[];
    targets: { project: string; env: string | null; secret: string | null }[];
    canWrite: boolean;
    expires: number | null;
    reason: string;
  }) {
    const given = await api!.giveGrants({
      users: input.users.map((email) => id("member", email)),
      agents: input.agents.map((name) => id("agent", name)),
      targets: input.targets.map((t) => ({
        project_id: id("project", t.project),
        ...(t.env ? { environment_id: id("env", `${t.project}/${t.env}`) } : {}),
        ...(t.secret ? { secret_id: t.secret } : {}),
      })),
      can_write: input.canWrite,
      expires_at: iso(input.expires),
      reason: input.reason,
    });
    const agentKeys = given.agent_grants.map((g) => {
      const agent = nameOf(ids.agent, g.agent_id) ?? g.agent_id;
      ids.grant.set(`${g.secret_id}|${agent}`, g.id);
      grantKind.set(`${g.secret_id}|${agent}`, {
        mode: g.mode ?? "relay",
        scope: g.scope ?? null,
      });
      return {
        secret: g.secret_id,
        agent,
        expires: g.expires_at ? secs(g.expires_at) : null,
      };
    });
    return {
      people: given.access_grants.map(toPersonGrant),
      agentKeys,
      scopes: given.scope_grants.map(toAgentScope),
      unchanged: given.unchanged,
    };
  },
  async revokeScope(grantId: string) {
    await api!.revokeAgentScopeGrant(grantId);
  },
  /** Restricts a secret to those who manage its project and those granted it, or opens it again (PK-3). */
  async restrict(secretId: string, project: string, env: string, restricted: boolean) {
    await api!.setSecretRestricted(id("project", project), id("env", `${project}/${env}`), secretId, restricted);
  },
  /**
   * Pauses or resumes every agent of the workspace. Answers what the server says now, with the holds read again: a
   * resume leaves agents stopped while another hold stops them (an admin freeze, a billing suspension).
   */
  async pauseAgents(paused: boolean): Promise<{ paused: boolean; holds: WorkspaceHold[] }> {
    // An API older than workspace holds answers none: keep what the console had.
    const reread = async () => {
      seed.holds.items = await Promise.resolve()
        .then(() => api!.listHolds())
        .catch(() => seed.holds.items);
    };
    try {
      seed.agentPause.on = await api!.setAgentPause(paused);
    } catch (e) {
      // A refusal (423: a billing or licence hold stops agents) may come from a hold placed after the page loaded:
      // read the holds again so the pill stops offering Resume.
      await reread();
      throw e;
    }
    await reread();
    return { paused: seed.agentPause.on, holds: seed.holds.items };
  },
  /** Places or changes an admin hold (`admin.*`); answers the workspace's live holds. */
  async placeHold(key: string, stops: string[], reason: string): Promise<WorkspaceHold[]> {
    seed.holds.items = await api!.placeHold(key, { stops, reason });
    return seed.holds.items;
  },
  /**
   * The workspace's live holds, read again. A hold placed or lifted while the page is open (by billing, a quarantine,
   * another admin) shows up without a reload. Undefined when the API did not answer (an API older than workspace
   * holds, or a failed read): the console then keeps what it shows, the agents pause included.
   */
  async holds(): Promise<WorkspaceHold[] | undefined> {
    const now = await Promise.resolve()
      .then(() => api!.listHolds())
      .catch(() => undefined);
    if (now) seed.holds.items = now;
    return now;
  },
  /** Lifts an admin hold; answers the workspace's live holds. */
  async liftHold(key: string): Promise<WorkspaceHold[]> {
    await api!.liftHold(key);
    seed.holds.items = await api!.listHolds();
    return seed.holds.items;
  },
  /** Whether every member's desktop app keeps agent hooks on. */
  agentHooks: () => api!.getAgentHooks(),
  /** Keeps them on, or leaves it to each member (owners and admins). */
  setAgentHooks: (required: boolean) => api!.setAgentHooks(required),
  /** How long an MCP client's agent sign-in lasts here. */
  agentSignIn: () => api!.getAgentSignIn(),
  /** Picks the agent sign-in length in days (owners and admins); answers what the server keeps. */
  setAgentSignIn: (days: number) => api!.setAgentSignIn(days),
  /** Marks one notification read, or all of them; the store follows once the API agreed. */
  async readNotices(id?: string) {
    await api!.markNotificationsRead(id);
  },
  /** Whether a newer release is out, as this self-hosted server last read it (owners and admins). */
  async installUpdate() {
    return api!.getInstallUpdate();
  },
  /** Marks every announcement published until now as seen by the signed-in user. */
  async seeAnnouncements() {
    return secs(await api!.markAnnouncementsSeen());
  },
  /** The org's rules and channels, for Notifications > Rules (owners and admins). */
  async notificationSettings(): Promise<{
    rules: NotificationRule[];
    channels: NotificationChannels;
  }> {
    const [rules, channels] = await Promise.all([api!.getNotificationRules(), api!.getNotificationChannels()]);
    return { rules, channels };
  },
  async setNotificationRule(rule: NotificationRule): Promise<NotificationRule[]> {
    return api!.setNotificationRules([rule]);
  },
  async setEmailAlerts(enabled: boolean): Promise<NotificationChannels> {
    return api!.setEmailAlerts(enabled);
  },
  async sendTestEmail(): Promise<"queued" | "unavailable"> {
    const state = await api!.sendTestEmail();
    // The server sends what is due when the inbox is next read: read it now, so the email goes out at once.
    await refreshNotices();
    return state;
  },
  async workspaceExport(id: string) {
    return api!.send<WorkspaceExportView>("GET", `/v1/workspace-exports/${encodeURIComponent(id)}`);
  },
  /** Only the user who asked for the export, with a 2FA code entered in the last few minutes to approve it. */
  async decideWorkspaceExport(id: string, approve: boolean) {
    return api!.send<WorkspaceExportView>(
      "POST",
      `/v1/workspace-exports/${encodeURIComponent(id)}/${approve ? "approve" : "deny"}`,
      {},
    );
  },
  /** Owners and admins: the methods the workspace accepts and whether it requires a code by email. */
  async setSignInRules(rules: SignInRules) {
    return api!.send<SignInRulesView>("PUT", "/v1/orgs/current/sign-in-rules", rules);
  },
  /** Owners and admins: let a member who cannot reach their email in without a code for 24 hours. */
  async giveSignInPass(userId: string) {
    return api!.send<{ expires_at: string }>(
      "POST",
      `/v1/orgs/current/members/${encodeURIComponent(userId)}/sign-in-pass`,
      {},
    );
  },
  /** Owners and admins, self-hosted: a one-time link for a member to choose a new password (24 hours). */
  async makePasswordResetLink(userId: string) {
    return api!.send<{ token: string; expires_at: string }>(
      "POST",
      `/v1/orgs/current/members/${encodeURIComponent(userId)}/password-reset-link`,
      {},
    );
  },
  /** Ask for a code by email at every sign-in, or stop. Needs this sign-in proven first. */
  async setAskEverySignIn(on: boolean) {
    return api!.send<CodeStatus>("PUT", "/v1/me/sign-in-code/setting", {
      ask_every_sign_in: on,
    });
  },
  /** A new authenticator app secret, shown once. Counts for nothing until `confirmAuthenticator`. */
  async startAuthenticator() {
    return api!.send<{ setup_key: string; otpauth_uri: string }>("POST", "/v1/me/authenticator", {});
  },
  /** Turn the authenticator app on with its first code; answers the recovery codes, shown once. */
  async confirmAuthenticator(code: string) {
    return api!.send<{ recovery_codes: string[] }>("POST", "/v1/me/authenticator/confirm", { code });
  },
  async removeAuthenticator() {
    return api!.send<CodeStatus>("DELETE", "/v1/me/authenticator");
  },
  /** For an action no endpoint serves: it refuses, so the console never says it saved what it did not. */
  async unsupported(what: string): Promise<never> {
    throw new Error(`${what} is not connected to the control plane yet.`);
  },
};

/** The email code calls, for a change that needs this sign-in proven first. */
export const signInCodes = (): CodeApi => codeApi(sendCode);

/** The same for a change that wants a code from the last few minutes ([`withFreshCode`]). */
export const stepUpCodes = (): CodeApi => stepUpApi(sendCode);

function sendCode(method: "GET" | "POST", path: `/v1/${string}`, body?: unknown): Promise<unknown> {
  return api ? api.send(method, path, body) : Promise.reject(new Error("Sample data has no sign-in codes."));
}

/** A workspace's sign-in rules as the API takes them. */
export interface SignInRules {
  allow_password: boolean;
  allow_google: boolean;
  allow_github: boolean;
  require_email_code: boolean;
}
interface SignInRulesView extends SignInRules {
  can_send: boolean;
}

/** A project's or an environment's name from its id, as the console names them. */
const nameOf = (map: Map<string, string>, value: string) => [...map].find(([, v]) => v === value)?.[0];

/** An environment's name within its project, from its id; null for none (a whole project). */
const envName = (project: string, envId: string | null | undefined) =>
  envId ? (nameOf(ids.env, envId) ?? `${project}/${envId}`).split("/").slice(1).join("/") : null;

function toAccountAccess(g: ServiceAccountGrant): AccountAccess {
  const project = nameOf(ids.project, g.project_id) ?? g.project_id;
  return {
    id: g.id,
    project,
    env: envName(project, g.environment_id) ?? g.environment_id,
    secretId: g.secret_id ?? null,
    includesRestricted: g.includes_restricted,
    active: g.active,
    expiresAt: g.expires_at,
  };
}

/** An agent's grant on a whole environment or project as the Grants page keeps it. */
function toAgentScope(a: AgentScopeGrant): seed.AgentScopeGrant {
  const project = nameOf(ids.project, a.project_id) ?? a.project_id;
  return {
    id: a.id,
    agent: nameOf(ids.agent, a.agent_id) ?? a.agent_id,
    project,
    env: envName(project, a.environment_id),
    expires: a.expires_at ? secs(a.expires_at) : null,
    given: secs(a.created_at),
    includesRestricted: a.includes_restricted,
  };
}

/** A grant to a person or a group as the Grants page keeps it. */
function toPersonGrant(a: AccessGrant): seed.PersonGrant {
  const project = nameOf(ids.project, a.project_id) ?? a.project_id;
  const env = envName(project, a.environment_id);
  return {
    id: a.id,
    who: a.user_id ? refName(`user:${a.user_id}`) : (a.group_id ?? ""),
    group: !a.user_id,
    project,
    env,
    secret: a.secret_id ?? null,
    canWrite: a.can_write,
    expires: a.expires_at ? secs(a.expires_at) : null,
    given: secs(a.created_at),
    canManage: a.can_manage,
  };
}

/** A notification as the console's stores keep it. The words come from the API, the same as the email's. */
function toNotice(n: Notification) {
  return {
    id: n.id,
    at: secs(n.created_at),
    read: n.read_at !== null,
    title: n.title,
    body: n.body,
    product: n.product,
    level: n.level,
    href: `#${n.payload.link}`,
  };
}

/** The megaphone's rows from the API. */
function toAnnouncements(list: AnnouncementList) {
  return list.items.map((a) => ({
    id: a.id,
    at: secs(a.publish_at),
    title: a.title,
    body: a.body,
    link: a.link_url ? { url: a.link_url, label: a.link_label ?? undefined } : undefined,
  }));
}

/** Reads the announcements again, as the megaphone opens. A failed read keeps what is shown. */
export async function refreshAnnouncements(): Promise<void> {
  if (!api) return;
  try {
    const list = await api.listAnnouncements();
    const { useAnnouncements, useAnnouncementsSeen } = await import("./pages/platform-store");
    useAnnouncements.set(toAnnouncements(list));
    useAnnouncementsSeen.set(list.seen_at ? secs(list.seen_at) : null);
  } catch {
    // The megaphone keeps its rows.
  }
}

/** Reads the inbox again and replaces the bell's and the inbox's rows. A failed read keeps what is shown. */
async function refreshNotices(): Promise<void> {
  if (!api) return;
  try {
    const page = await api.listNotifications();
    const { useNotices } = await import("./pages/platform-store");
    useNotices.set(page.items.map(toNotice));
  } catch {
    // The next read tries again; the bell keeps its rows meanwhile.
  }
}

/** How often an open console reads the inbox where the server has no live updates. Each read also sends due email. */
const NOTICE_POLL_MS = 30_000;

/**
 * True when a timer may read from the API: only where the server has no live updates (`live-updates.ts`), and then
 * only while someone uses the page ({@link inUse}).
 */
export function pollingAllowed(now = Date.now()): boolean {
  return !liveOffered() && inUse(now);
}

let polling: ReturnType<typeof setInterval> | undefined;
/**
 * Reads the inbox when the server says it changed. Without live updates: every 30 seconds while {@link pollingAllowed},
 * and at once when the page comes back into view.
 */
function followNotices(): void {
  if (polling || typeof document === "undefined") return;
  onLive("inbox", () => void refreshNotices());
  polling = setInterval(() => {
    if (pollingAllowed()) void refreshNotices();
  }, NOTICE_POLL_MS);
  document.addEventListener("visibilitychange", () => {
    if (document.visibilityState === "visible" && !liveOffered()) void refreshNotices();
  });
}

/**
 * Make a change: with a control plane, `call` it and run `local` (the page's own update) only once it succeeded,
 * else tell the user through `fail` and change nothing. On sample data there is no call.
 */
export function write<T>(
  call: (r: typeof remote) => Promise<T>,
  local: (result?: T) => void,
  fail: (message: string) => void,
) {
  if (!api) return local();
  call(remote).then(local, (e: unknown) => fail(failure(e)));
}

/**
 * Whether a refused change was kept and waits for approval (the environment asks for one): nothing
 * failed, and nothing changed yet.
 */
export const waitsForApproval = (e: unknown) =>
  (e as { problem?: { type?: string } } | null)?.problem?.type === "urn:locksmith:problem:approval-required";

/** What a failed change tells the user. A plan's limit says so, and where to go past it. */
export function failure(e: unknown): string {
  const problem = (e as { problem?: { type?: string } } | null)?.problem;
  const message = e instanceof Error ? e.message : String(e);
  if (problem?.type === PLAN_LIMIT) {
    const sentence = message.endsWith(".") ? message : `${message}.`;
    return selfHosted() || !paid.billing ? sentence : `${sentence} Upgrade to add more (Plan and billing).`;
  }
  // The workspace started asking for a code by email after this sign-in: the code page comes with a reload.
  if (problem?.type === "urn:locksmith:problem:second-step-required")
    return "This workspace now asks for a code by email. Reload the page to get one.";
  return message;
}

/**
 * `write` as a promise, for a button that shows it is busy until the change is done: resolves with the API's answer
 * (undefined on sample data), rejects with the message to show.
 */
export function send<T>(call: (r: typeof remote) => Promise<T>): Promise<T | undefined> {
  if (!api) return Promise.resolve(undefined);
  return call(remote).catch((e: unknown) => {
    // The problem type and the HTTP status stay on the error, so a caller can tell "enter a code first" or a 403
    // from another failure.
    const { problem, status } = (e ?? {}) as {
      problem?: unknown;
      status?: unknown;
    };
    throw Object.assign(new Error(failure(e)), {
      problem,
      ...(typeof status === "number" ? { status } : {}),
    });
  });
}

/** True when the console talks to an API, false on sample data. */
export const isLive = () => api !== undefined;

/** One export of every value in the workspace, as asked for by `smith export --workspace`. It holds no value. */
export interface WorkspaceExportView {
  id: string;
  code: string;
  state: "waiting" | "approved" | "denied" | "expired";
  item_count: number;
  created_at: string;
  expires_at: string;
}

/** One event of the signed-in user's own account log (`GET /v1/me/activity`), as the API names it. */
export interface AccountEventView {
  seq: number;
  at: string;
  kind: string;
  outcome: string;
  actor: string;
  attrs: Record<string, unknown>;
  digest: string;
}
/** A page of the signed-in user's account log, newest first, from `cursor` (the previous page's `next`). */
export async function accountEvents(
  cursor: string | null,
): Promise<{ items: AccountEventView[]; next: string | null }> {
  const page = await api!.send<{ items: AccountEventView[]; next?: string }>(
    "GET",
    `/v1/me/activity${cursor ? `?cursor=${encodeURIComponent(cursor)}` : ""}`,
  );
  return { items: page.items, next: page.next ?? null };
}

/** What deleting the account does to one workspace. */
export interface DeletionWorkspace {
  id: string;
  name: string;
  /** `needs_owner` and `install` stop the deletion until someone else is an owner; `kept` stops it for `reason`. */
  outcome: "left" | "deleted" | "needs_owner" | "install" | "kept";
  reason?: string;
  other_members: number;
  secret_count: number;
}
/** What deleting the account does, or when it is erased once the user asked (`GET /v1/me/deletion`). */
export interface AccountDeletionView {
  erase_after?: string;
  email?: string;
  managed: boolean;
  undo_days: number;
  workspaces: DeletionWorkspace[];
}
export const myDeletion = () => api!.send<AccountDeletionView>("GET", "/v1/me/deletion");
export const deleteMyAccount = (confirm: string) =>
  api!.send<{ erase_after: string }>("POST", "/v1/me/deletion", { confirm });

/** A deleted workspace its owner can still bring back (`GET /v1/me/deleted-orgs`). */
export interface DeletedWorkspace {
  id: string;
  name: string;
  deleted_at: string;
  erase_after: string;
}
export const myDeletedWorkspaces = async () =>
  (await api!.send<{ items: DeletedWorkspace[] }>("GET", "/v1/me/deleted-orgs")).items;
export const restoreWorkspace = (id: string) =>
  api!.send<unknown>("POST", `/v1/orgs/${encodeURIComponent(id)}/restore`, {});
/** The number of secrets in the workspace the console is showing, as its owner deletes it. */
export const currentSecretCount = async () =>
  (await myDeletion()).workspaces.find((w) => w.id === currentOrg)?.secret_count;
/** Opens one page of one of the user's workspaces; another workspace than the one shown needs a reload. */
export function openWorkspaceAt(orgId: string, hash: string) {
  location.hash = hash;
  if (!api || orgId === currentOrg) return;
  rememberOrg(orgId);
  location.reload();
}

/** A browser the user signed in to the console from (`GET /v1/me/devices`), as the API names it. */
export interface DeviceView {
  id: string;
  /** `computer`, `phone`, `tablet`, `unknown`, or a kind a newer API adds. */
  kind: string;
  browser?: string;
  os?: string;
  current: boolean;
  signed_in: boolean;
  first_seen_at: string;
  last_seen_at: string;
  ip?: string;
  location?: string;
}
export const myDevices = async () => (await api!.send<{ items: DeviceView[] }>("GET", "/v1/me/devices")).items;
export const signOutDevice = (id: string) => api!.send<unknown>("DELETE", `/v1/me/devices/${encodeURIComponent(id)}`);
export const signOutOtherDevices = () => api!.send<unknown>("POST", "/v1/me/devices/sign-out-others", {});

/** An API key, as the lists show it: never its text. It is a user's or a service account's. */
export interface ApiKeyView {
  id: string;
  /** The user it acts as; a service account's key has `service_account_id` instead. */
  user_id?: string;
  service_account_id?: string;
  name: string;
  prefix: string;
  last4: string;
  /** Area to level; an area left out is closed to the key. */
  access: Record<string, string>;
  all_projects: boolean;
  project_ids: string[];
  allowed_cidrs: string[];
  /** A service account's key that also reads secrets in production environments. */
  reads_production?: boolean;
  state: "active" | "expired" | "revoked";
  replaced_by?: string;
  created_at: string;
  expires_at: string;
  last_used_at?: string;
  last_used_ip?: string;
}
/** The workspace's rules for its users' API keys. */
export interface ApiKeyRules {
  enabled: boolean;
  max_days: number;
  max_days_presets: number[];
  max_per_user: number;
  /** For each shorter limit, how many keys would outlast it. Empty for a user who cannot change the limit. */
  outlasting: { max_days: number; keys: number }[];
}
export interface NewApiKeyInput {
  name: string;
  access: Record<string, string>;
  all_projects: boolean;
  project_ids: string[];
  allowed_cidrs: string[];
  expires_in_days: number;
}
/** A page of API keys: the signed-in user's, or everyone's for whoever may manage them. */
export async function apiKeys(
  all: boolean,
  cursor: string | null,
): Promise<{ items: ApiKeyView[]; next: string | null }> {
  const query = new URLSearchParams({
    ...(all ? { all: "true" } : {}),
    ...(cursor ? { cursor } : {}),
  }).toString();
  const page = await api!.send<{ items: ApiKeyView[]; next?: string }>(
    "GET",
    `/v1/api-keys${query ? `?${query}` : ""}`,
  );
  return { items: page.items, next: page.next ?? null };
}
/** Makes a key. Its text is in this answer and in no other. */
export const createApiKey = (input: NewApiKeyInput) =>
  api!.send<{ api_key: ApiKeyView; key: string }>("POST", "/v1/api-keys", input);
export const replaceApiKey = (id: string, overlapHours: number, expiresInDays: number) =>
  api!.send<{ api_key: ApiKeyView; key: string }>("POST", `/v1/api-keys/${encodeURIComponent(id)}/replace`, {
    overlap_hours: overlapHours,
    expires_in_days: expiresInDays,
  });
export const revokeApiKey = (id: string) => api!.send<unknown>("DELETE", `/v1/api-keys/${encodeURIComponent(id)}`);
export const apiKeyRules = () => api!.send<ApiKeyRules>("GET", "/v1/api-keys/settings");
export type ApiKeyRulesChange = {
  enabled?: boolean;
  max_days?: number;
  shorten_existing?: boolean;
};
export const setApiKeyRules = (change: ApiKeyRulesChange) =>
  api!.send<ApiKeyRules>("PUT", "/v1/api-keys/settings", change);

/** What a service account may do in the API. All its keys have it. */
export interface ServiceAccountAccessView {
  access: Record<string, string>;
  all_projects: boolean;
  project_ids: string[];
  /** It may change production and restricted secrets too. */
  production: boolean;
  /** Make and remove agent identities and give access. Needs every project and `agent_access` at `change`. */
  manage_agents: boolean;
}
const accountPath = (id: string, rest: string) => `/v1/service-accounts/${encodeURIComponent(id)}/${rest}` as const;
export const serviceAccountAccess = (id: string) =>
  api!.send<ServiceAccountAccessView>("GET", accountPath(id, "access"));
export const setServiceAccountAccess = (id: string, access: ServiceAccountAccessView) =>
  api!.send<ServiceAccountAccessView>("PUT", accountPath(id, "access"), access);
export async function serviceAccountKeys(id: string, cursor: string | null) {
  const query = cursor ? `?${new URLSearchParams({ cursor }).toString()}` : "";
  const page = await api!.send<{ items: ApiKeyView[]; next?: string }>("GET", accountPath(id, `api-keys${query}`));
  return { items: page.items, next: page.next ?? null };
}
export const createServiceAccountKey = (
  id: string,
  input: Pick<NewApiKeyInput, "name" | "allowed_cidrs" | "expires_in_days"> & {
    reads_production: boolean;
  },
) => api!.send<{ api_key: ApiKeyView; key: string }>("POST", accountPath(id, "api-keys"), input);

/** Agents' calls that wait, or waited, for a person's yes, newest first; none on sample data. */
export const agentApprovals = async (state?: AgentApproval["state"]): Promise<AgentApproval[]> =>
  api ? api.listAgentApprovals(state ? { state } : {}) : [];

/** The MCP servers of the workspace, by name: what someone may ask access to. */
export async function serversToAsk(): Promise<McpServer[]> {
  const servers = api ? await api.listMcpServers() : (await import("./pages/mcp-servers-data")).sampleState().servers;
  return [...servers].sort((a, b) => a.display_name.localeCompare(b.display_name));
}

/** How many answered requests for access the list goes back. */
const ANSWERED_SHOWN = 200;
/** Requests for access, newest first: every one that waits, and the latest of the rest. */
export async function accessRequests(whose?: "me" | "approval"): Promise<AccessRequest[]> {
  if (!api) return (await import("./sampleRequests")).sampleRequests(whose);
  const only = whose ? { for: whose } : {};
  const [waiting, rest] = await Promise.all([
    api.listAccessRequests({ ...only, waiting: true }),
    whose === "approval"
      ? []
      : api.listAccessRequests({
          ...only,
          waiting: false,
          max: ANSWERED_SHOWN,
        }),
  ]);
  return [...waiting, ...rest].sort((a, b) => b.created_at.localeCompare(a.created_at));
}

type ApiOf<K extends keyof Client> = Awaited<ReturnType<Extract<Client[K], (...a: never[]) => unknown>>>;
type AgentProfileOf = ApiOf<"listAgentProfiles">["items"][number];

/** An agent as the pages read it. */
function toAgent(a: ApiOf<"listAgents">[number], p: AgentProfileOf | undefined) {
  const seen = p?.usage.last_seen_at;
  return {
    name: a.name,
    description: a.description,
    icon: "s_claude" as const,
    machine: p?.product ? [p.product, p.mcp?.version].filter(Boolean).join(" ") : "",
    enrolled: secs(a.created_at),
    // Null until its first call through the gateway. An API that sends no profile leaves the last change.
    lastSeen: seen ? secs(seen) : p ? null : secs(a.updated_at),
    limits: a.limits,
    ...(p ? { profile: p } : {}),
  };
}

/** A secret as the pages read it, with the grants on it. */
const toSecret = (
  p: { name: string },
  e: { name: string; restricted?: boolean },
  s: ApiOf<"listSecrets">[number],
  grants: ApiOf<"listGrants">,
  agentName: ReadonlyMap<string, string>,
): seed.Secret => ({
  id: s.id,
  project: p.name,
  env: e.name,
  name: s.name,
  version: s.version_count,
  updated: secs(s.updated_at),
  lastUsed: s.last_used_at ? secs(s.last_used_at) : null,
  restricted: s.restricted || e.restricted,
  // Only owners and admins are told a secret is a decoy; to everyone else it reads like any other.
  decoy: s.decoy === true || undefined,
  cloudRole: s.cloud_role || undefined,
  dynamic: s.dynamic || undefined,
  grants: grants.map((g) => ({
    agent: agentName.get(g.agent_id) ?? g.agent_id,
    expires: g.expires_at ? secs(g.expires_at) : null,
    mode: g.mode,
    given: secs(g.created_at),
  })),
});

const toEnv = (e: ApiOf<"listEnvironments">[number]) => ({
  name: e.name,
  production: e.production,
  limits: e.agent_limits?.limits
    ? {
        limits: e.agent_limits.limits,
        agentIdentities: e.agent_limits.agent_identities,
      }
    : undefined,
});

/** A project as the pages read it, with its environments. */
const toProject = (p: ApiOf<"listProjects">[number], envs: ApiOf<"listEnvironments">) =>
  Object.assign(seed.newProject(p.name, envs.map(toEnv)), {
    description: p.description,
    avatar: p.avatar ?? undefined,
  });

/** Learns a grant's id and kind, so the pages can change it. */
function learnGrant(g: ApiOf<"listGrants">[number], agent: string | undefined) {
  ids.grant.set(`${g.secret_id}|${agent}`, g.id);
  grantKind.set(`${g.secret_id}|${agent}`, {
    mode: g.mode,
    scope: g.scope ?? null,
  });
}

/** The viewer's role in a project, as the API enforces it; undefined when they cannot open it. */
function ownRole(
  p: { id: string; name: string },
  reach: ApiOf<"projectRoles">,
  email: string,
): seed.ProjectRole | undefined {
  const rank = { viewer: 1, developer: 2, admin: 3 } as const;
  const one = reach.projects.find((x) => x.project_id === p.id)?.role;
  const best = [reach.everywhere, one].reduce<keyof typeof rank | null | undefined>(
    (a, b) => (!a ? b : !b ? a : rank[a] >= rank[b] ? a : b),
    undefined,
  );
  // Without a role, a grant to the viewer (or to a group of theirs) in the project still opens it (PK-2): they
  // see the granted secrets only, so they open it as a viewer.
  const granted = seed.personGrants.some((g) => g.project === p.name && (g.who === email || (g.group && !g.canManage)));
  const role = best ?? (granted ? "viewer" : undefined);
  return role && (cap(role) as seed.ProjectRole);
}

/** Tells the pages which projects the viewer manages by a role on the project itself, and where they have none. */
function learnManaged(projects: { id: string; name: string }[], reach: ApiOf<"projectRoles">) {
  const admin = new Set(reach.projects.filter((x) => x.role === "admin").map((x) => x.project_id));
  setManagedProjects(projects.filter((p) => admin.has(p.id)).map((p) => p.name));
  const withRole = new Set(reach.projects.map((x) => x.project_id));
  setGrantOnlyProjects(reach.everywhere ? [] : projects.filter((p) => !withRole.has(p.id)).map((p) => p.name));
}

/** What {@link learnNew} looks for: things an app, another user or another tab made while this console was open. */
const NEW_KINDS = ["project.created", "environment.created", "secret.created", "agent.created", "grant.created"];
/** The newest event read, so {@link learnNew} looks only at what came after it. */
let newestSeq = 0;
let learning: Promise<Learned | null> | undefined;
export interface Learned {
  agents: seed.Agent[];
  projectMembers: typeof seed.projectMembers;
}

/**
 * Adds what was made elsewhere since the console opened (by a connected app, another user, another tab): its projects,
 * environments, secrets, agents and grants. One small read of the audit log when nothing is new; then only the lists
 * that hold something this console does not know. Answers what the shell keeps in its own state, or null for nothing new.
 */
export function learnNew(): Promise<Learned | null> {
  learning ??= readNew()
    .then((found) => {
      if (found) shell?.(found);
      return found;
    })
    .finally(() => (learning = undefined));
  return learning;
}

/**
 * What the viewer may open, in one line to compare: their permissions and, unless they open every project, their project
 * roles and the projects they see.
 */
const accessLine = (
  permissions: Iterable<string>,
  reach: ApiOf<"projectRoles">,
  projects: ApiOf<"listProjects">,
): string => {
  const held = [...permissions].sort();
  if (held.includes("projects.all")) return JSON.stringify(held);
  const roles = reach.projects.map((p) => `${p.project_id} ${p.role}`).sort();
  return JSON.stringify([held, reach.everywhere, roles, reach.everywhere ? [] : projects.map((p) => p.id).sort()]);
};
/** The access the console on screen was drawn for; null when the API did not say. */
let ownAccess: string | null = null;

/** Whether the viewer's own access changed since the console opened, or they are no longer in the workspace. */
export async function ownAccessChanged(): Promise<boolean> {
  if (!api || ownAccess === null) return false;
  const client = api;
  const was = ownAccess;
  try {
    const mine = await client.myPermissions();
    const all = mine.permissions.includes("projects.all");
    const [reach, projects] = all
      ? [{ everywhere: null, projects: [] }, []]
      : await Promise.all([client.projectRoles(), client.listProjects()]);
    return accessLine(mine.permissions, reach, projects) !== was;
  } catch (e) {
    const status = (e as { status?: number } | null)?.status;
    if (status === 403 || status === 404) return true;
    throw e;
  }
}

let shell: ((found: Learned) => void) | undefined;
/** The shell takes what any page's {@link learnNew} finds: it is read once, so a result nobody took would be lost. */
export function onLearned(take: (found: Learned) => void): () => void {
  shell = take;
  return () => {
    if (shell === take) shell = undefined;
  };
}

async function readNew(): Promise<Learned | null> {
  if (!api) return null;
  const client = api;
  const page = await client.listAuditEvents({
    limit: 100,
    filter: { kind: NEW_KINDS },
  });
  const events = page.items.filter((e) => e.seq > newestSeq);
  if (!events.length) return null;
  const { useSecrets } = await import("./pages/gateway-data");
  const attr = (e: AuditEvent, k: string) => {
    const v = (e.attrs as Record<string, { id?: unknown } | undefined> | null)?.[k]?.id;
    return typeof v === "string" ? v : undefined;
  };
  const known = {
    project: new Set(ids.project.values()),
    env: new Set(ids.env.values()),
    agent: new Set(ids.agent.values()),
    grant: new Set(ids.grant.values()),
    secret: new Set(useSecrets.get().map((s) => s.id)),
  };
  const projectsToRead = new Set<string>();
  const envsToRead = new Set<string>();
  const agentsToRead = new Set<string>();
  let newAgent = false;
  for (const e of events) {
    const target = e.target?.split(":")[1] ?? "";
    const project = attr(e, "project_id");
    const env = attr(e, "environment_id");
    const agent = attr(e, "agent_id");
    if (e.kind === "project.created" && project && !known.project.has(project)) projectsToRead.add(project);
    if (e.kind === "environment.created" && project && env && !known.env.has(env)) projectsToRead.add(project);
    if (e.kind === "secret.created" && project && env && !known.secret.has(target)) {
      if (!known.env.has(env)) projectsToRead.add(project);
      envsToRead.add(env);
    }
    if (e.kind === "agent.created" && !known.agent.has(target)) newAgent = true;
    if (e.kind === "grant.created" && agent && !known.grant.has(target)) {
      if (!known.agent.has(agent)) newAgent = true;
      agentsToRead.add(agent);
    }
  }

  // Read everything first and show it after: a read that fails half-way leaves nothing marked as known, so the next look
  // finds all of it again.
  let projects: ApiOf<"listProjects"> = [];
  let reach: ApiOf<"projectRoles"> | undefined;
  if (projectsToRead.size || envsToRead.size)
    [projects, reach] = await Promise.all([client.listProjects(), client.projectRoles()]);
  // One this viewer may not open is not in the list, and stays unknown. A project whose environment holds something new
  // is read too, for the environment's name and whether it is restricted.
  const touched = new Set(events.flatMap((e) => attr(e, "project_id") ?? []));
  const found = projects.filter((p) => projectsToRead.has(p.id) || touched.has(p.id));
  const envs = await mapLimit(found, FAN_OUT, (p) => client.listEnvironments(p.id));
  for (const e of envs.flat()) if (!known.env.has(e.id)) envsToRead.add(e.id);

  let fresh: ApiOf<"listAgents"> = [];
  let profiles: AgentProfileOf[] = [];
  if (newAgent) {
    const [list, read] = await Promise.all([
      client.listAgents(),
      client.listAgentProfiles().catch(() => ({ items: [] as AgentProfileOf[] })),
    ]);
    fresh = list.filter((a) => !known.agent.has(a.id));
    profiles = read.items;
  }
  const agentName = new Map([...ids.agent].map(([name, id]) => [id, name]));
  for (const a of fresh) agentName.set(a.id, a.name);
  const grants = (
    await mapLimit(
      [...agentsToRead].filter((a) => agentName.has(a)),
      FAN_OUT,
      (a) => client.listGrants(a),
    )
  ).flat();

  const places = found.flatMap((project, i) =>
    envs[i]!.filter((e) => envsToRead.has(e.id)).map((env) => ({
      project,
      env,
    })),
  );
  const lists = await mapLimit(places, FAN_OUT, async (at) => ({
    at,
    secrets: await client.listSecrets(at.project.id, at.env.id),
  }));

  let members = seed.projectMembers;
  if (reach) learnManaged(projects, reach);
  found.forEach((p, i) => {
    ids.project.set(p.name, p.id);
    for (const e of envs[i]!) ids.env.set(`${p.name}/${e.name}`, e.id);
    const row = toProject(p, envs[i]!);
    const at = seed.projects.findIndex((x) => x.id === p.name);
    if (at < 0) seed.projects.push(row);
    else seed.projects[at] = row;
    const email = seed.account.email;
    const role = email && reach ? ownRole(p, reach, email) : undefined;
    if (email && role) members = { ...members, [p.name]: { ...members[p.name], [email]: role } };
  });
  for (const a of fresh) ids.agent.set(a.name, a.id);
  const agents: seed.Agent[] = fresh.map((a) =>
    toAgent(
      a,
      profiles.find((p) => p.agent_id === a.id),
    ),
  );
  for (const g of grants) learnGrant(g, agentName.get(g.agent_id));
  const read = lists.flatMap(({ at, secrets }) => secrets.map((s) => toSecret(at.project, at.env, s, [], agentName)));
  // The ledger and the sessions name secrets from this list (refName).
  const named = new Set(seed.secrets.map((s) => s.id));
  seed.secrets.push(...read.filter((s) => !named.has(s.id)));
  useSecrets.set((now) => {
    const have = new Set(now.map((s) => s.id));
    const added = read.filter((s) => !have.has(s.id));
    return [...now, ...added].map((s) => {
      const given = grants.filter((g) => g.secret_id === s.id);
      if (!given.length) return s;
      const who = new Set(given.map((g) => agentName.get(g.agent_id)));
      return {
        ...s,
        grants: [
          ...s.grants.filter((g) => !who.has(g.agent)),
          ...given.map((g) => ({
            agent: agentName.get(g.agent_id) ?? g.agent_id,
            expires: g.expires_at ? secs(g.expires_at) : null,
            mode: g.mode,
            given: secs(g.created_at),
          })),
        ],
      };
    });
  });
  // Only once everything was read: after a failure the next look finds the same events again.
  newestSeq = Math.max(newestSeq, ...events.map((e) => e.seq));
  return { agents, projectMembers: members };
}

function groupBy<T>(rows: T[], key: (row: T) => string): Map<string, T[]> {
  const out = new Map<string, T[]>();
  for (const row of rows) {
    const list = out.get(key(row));
    if (list) list.push(row);
    else out.set(key(row), [row]);
  }
  return out;
}

/** `orgId` is "current" for a signed-in person: the control plane takes the organization from the token. */
export async function load(
  client: Client,
  orgId: string,
  viewer?: { name: string; email: string },
  own?: { orgs: OrgChoice[]; chosen: OrgChoice },
): Promise<void> {
  const api = client;
  // Not needed to open the console: an API that lacks it, or cannot answer, gives `otherwise`, and the page opens.
  const extra = <T, F>(from: () => Promise<T>, otherwise: F): Promise<T | F> =>
    Promise.resolve()
      .then(from)
      .catch(() => otherwise);
  // What the viewer may do here. An API that cannot answer leaves it to their built-in role.
  const role = own?.chosen.role ?? "owner";
  const mayDo = extra(() => api.myPermissions(), null).then((p) => p && new Set(p.permissions));
  // Everything is asked for together and none waits for another; the client sends only a few at once. The one that
  // waits is the invites, for the viewer's permissions.
  const [
    [org, projects, agents, audit, tools, clients, members, workloads, defaultEnvs, sessions, paused, icon, reach],
    // One list each for the whole workspace, never a read per project, agent or environment.
    [allEnvs, grants, allSecrets],
    [permissions, allInvites, me],
    [profiles, gatewayBindings, plan, flags, policyList, setup, notices, announcements, hubConnections],
    [accessGrants, scopeGrants, rules, holds, shares],
  ] = await Promise.all([
    Promise.all([
      api.getOrg(orgId),
      api.listProjects(),
      api.listAgents(),
      api.listAuditEvents({ limit: 100 }),
      api.listMcpTools(),
      api.listMcpClients(),
      api.listMembers(),
      api.listWorkloadIdentities(),
      api.listDefaultEnvironments(),
      api.listAgentSessions(),
      api.getAgentPause(),
      api.getOrgIcon(),
      api.projectRoles(),
    ]),
    Promise.all([api.listAllEnvironments(), api.listAllGrants(), api.listAllSecrets()]),
    Promise.all([
      mayDo,
      // Invites need a signed-in owner or admin: the API refuses the list to a member, and with the dev org header.
      // Asking anyway would stop a member's console from opening at all.
      mayDo.then((may) =>
        viewer && (may?.has("members.view") ?? (role === "owner" || role === "admin")) ? api.listInvites() : [],
      ),
      // The viewer's own profile: how they signed in, and the name and picture they chose. An API without it shows the
      // token's name, and no provider.
      viewer ? extra(() => api.getMe(), null) : null,
    ]),
    Promise.all([
      // Without them agents show without the details.
      extra(() => api.listAgentProfiles(), { items: [], network: false }),
      extra(() => api.listGatewayBindings(), []),
      // Without the plan: Free with no limits, and the API still enforces whatever the plan says.
      extra(() => api.entitlements(), null),
      // Without the release toggles: every flag on its code default.
      extra(() => api.flags(), null),
      // Without the policies: the defaults, which the API enforces.
      extra(() => api.listPolicies(), null),
      // Without the setup progress: this browser's copy.
      extra(() => api.send<SetupProgress>("GET", "/v1/me/setup"), null),
      // Without the inbox: an empty bell, and the next poll tries again.
      extra(() => api.listNotifications(), null),
      extra(() => api.listAnnouncements(), null),
      // Apps authorized on the hub MCP (Authorize page).
      extra(() => api.listHubConnections(), []),
    ]),
    Promise.all([
      extra(() => api.listAccessGrants(), []),
      extra(() => api.listAgentScopeGrants(), []),
      extra(() => api.send<SignInRulesView>("GET", "/v1/orgs/current/sign-in-rules"), null),
      // Without the holds (an older API): no hold notice.
      extra(() => api.listHolds(), []),
      extra(() => api.listShares(), []),
    ]),
  ]);
  const profileOf = new Map(profiles.items.map((p) => [p.agent_id, p]));
  setLivePlan(plan);
  setLiveFlags(flags);
  if (policyList)
    seed.policies.items = policyList.map((p) => ({
      policy: p.policy,
      enabled: p.enabled,
    }));
  connectSetup((patch) => api.send("PATCH", "/v1/me/setup", patch), org.id, setup);
  const envsOf = groupBy(allEnvs, (e) => e.project_id);
  const secretsOf = groupBy(allSecrets, (s) => s.environment_id);
  const envs = projects.map((p) => envsOf.get(p.id) ?? []);
  const agentName = new Map(agents.map((a) => [a.id, a.name]));
  // Each secret's grants, found by its id instead of scanning every grant for every secret.
  const grantsBySecret = groupBy(grants, (g) => g.secret_id);
  const secrets = projects.flatMap((p, i) =>
    envs[i]!.flatMap((e) =>
      (secretsOf.get(e.id) ?? []).map((s) => toSecret(p, e, s, grantsBySecret.get(s.id) ?? [], agentName)),
    ),
  );

  seed.live.on = true;
  currentOrg = org.id;
  currentOrgRef = org.seal_ref;
  projects.forEach((p, i) => {
    ids.project.set(p.name, p.id);
    for (const e of envs[i]!) ids.env.set(`${p.name}/${e.name}`, e.id);
  });
  for (const a of agents) ids.agent.set(a.name, a.id);
  identities = workloads;
  for (const w of workloads) ids.machine.set(w.name, w.id);
  for (const g of grants) learnGrant(g, agentName.get(g.agent_id));
  put(seed.defaults.envs, defaultEnvs);
  put(
    seed.projects,
    projects.map((p, i) => toProject(p, envs[i]!)),
  );
  put(seed.secrets, secrets);
  put(
    seed.agents,
    agents.map((a) => toAgent(a, profileOf.get(a.id))),
  );
  put(seed.events, audit.items.map(toEvent));
  older = audit.next ?? null;
  newestSeq = Math.max(0, ...audit.items.map((e) => e.seq));
  // Every organization the person is in, so the switcher can offer them; with the dev org header, just this one.
  if (own) {
    orgs = own.orgs;
    chosen = own.orgs.indexOf(own.chosen);
    put(
      seed.workspaces,
      own.orgs.map((o) => ({
        name: o.name,
        sub: cap(o.role),
      })),
    );
  } else put(seed.workspaces, [{ name: org.name, sub: org.region }]);
  // The workspace on screen carries what the control plane keeps for it beyond its name.
  const shown = seed.workspaces[own ? chosen : 0];
  if (shown) Object.assign(shown, { icon: icon ?? undefined, region: org.region });
  // The viewer first: the console reads the first member as "me". The API names nobody, so a member is shown
  // by email, and the viewer by the name in their token. With the dev org header nobody is the viewer.
  const mine = (m: { email?: string | null }) => Boolean(viewer?.email) && m.email === viewer?.email;
  const now = Date.now();
  setPermissions(permissions);
  ownAccess = permissions && accessLine(permissions, reach, projects);
  const invites = allInvites.filter((i) => !i.accepted_at && !i.revoked_at && Date.parse(i.expires_at) > now);
  for (const m of members) {
    if (m.email) ids.member.set(m.email, m.user_id);
    for (const g of m.groups ?? []) ids.group.set(g.name, g.id);
  }
  put(seed.personGrants, accessGrants.map(toPersonGrant));
  put(seed.agentScopeGrants, scopeGrants.map(toAgentScope));
  for (const i of invites) ids.invite.set(i.email, i.id);
  const pending = invites.map((i) => ({
    name: i.email.split("@")[0]!,
    email: i.email,
    role: cap(i.role),
    team: "",
    invited: true,
  }));
  seed.account.login = me?.login ?? { kind: "", name: "" };
  seed.account.issuer = me?.issuer;
  seed.account.signInMethods = me?.sign_in_methods ?? [];
  seed.account.displayName = me?.display_name ?? undefined;
  // The API knows a user's name only once it is saved: until then other users see this one by email. Save the name
  // from the sign-in (the one given at sign-up) the first time, once; it can be changed under User settings.
  const signedInName = viewer?.name?.trim();
  if (me && !me.display_name && signedInName && signedInName !== viewer?.email && signedInName.length <= 100)
    void Promise.resolve()
      .then(() => api.setDisplayName(signedInName))
      .catch(() => undefined);
  // Emails cannot read the browser, so save its time zone for them whenever it differs from the saved one (a
  // laptop that travelled, or the first sign-in). Emails show times in it; without one they show GMT.
  const zone = browserTimeZone();
  if (me && zone && me.time_zone !== zone)
    void Promise.resolve()
      .then(() => api.setTimeZone(zone))
      .catch(() => undefined);
  seed.account.askEverySignIn = me?.ask_every_sign_in ?? false;
  seed.account.workspaces = me ? { created: me.workspaces_created, max: me.max_created_workspaces } : undefined;
  // Who the viewer is, for every page that asks "is this me?" (see `viewer` in ./data.ts).
  seed.account.userId = me?.user_id ?? undefined;
  seed.account.email = me?.email ?? viewer?.email ?? undefined;
  if (rules)
    Object.assign(seed.signInRules, {
      allow_password: rules.allow_password,
      allow_google: rules.allow_google,
      allow_github: rules.allow_github,
      require_email_code: rules.require_email_code,
      canSend: rules.can_send,
    });
  const people = [...members]
    .sort((x, y) => Number(mine(y)) - Number(mine(x)))
    .map((m) => ({
      name: m.display_name || (mine(m) && viewer?.name) || m.email || "Unknown",
      avatar: m.avatar ?? undefined,
      email: m.email ?? "",
      id: m.user_id,
      role: cap(m.role),
      team: (m.groups ?? []).map((g) => g.name).join(", "),
      groups: (m.groups ?? []).map((g) => g.name),
      projects: m.project_names ?? undefined,
      // The API reports when a member joined, not when they were last active: leave it unset rather than invent one.
      joined: secs(m.created_at),
      agentsBlock: m.agents_blocked ? { until: m.agents_blocked_until ?? null } : null,
    }));
  // An organization with no membership rows yet (created before memberships existed) still needs a viewer.
  put(
    seed.members,
    people.length
      ? [...people, ...pending]
      : [
          {
            name: me?.display_name || viewer?.name || "You",
            email: viewer?.email ?? "",
            role: "Owner",
            team: "",
            avatar: me?.avatar ?? undefined,
          },
          ...pending,
        ],
  );
  // After the secrets: a session names the secret it uses.
  put(seed.sessions, sessions.map(toSession));
  seed.agentPause.on = paused;
  seed.holds.items = holds;
  put(seed.shares, shares.map(toShare));
  put(seed.connections, []);
  put(seed.groups, []);
  for (const k of Object.keys(seed.projectMembers)) delete seed.projectMembers[k];
  // The viewer's own project roles, as the API enforces them. The open build makes every member a project admin;
  // with groups and project roles (Team) a member opens only the projects they were added to.
  learnManaged(projects, reach);
  if (viewer?.email) {
    for (const p of projects) {
      const role = ownRole(p, reach, viewer.email);
      if (role) seed.projectMembers[p.name] = { [viewer.email]: role };
    }
  }

  // The stores copy ./data when their modules are first evaluated, so they are imported only now.
  const [platform, gateway, bindingStore] = await Promise.all([
    import("./pages/platform-store"),
    import("./pages/gateway-data"),
    import("./pages/bindings-data"),
  ]);
  bindingStore.useBindings.set(bindingRows(gatewayBindings));
  // The API reports each tool's switch; what kind of tool it is comes from the console's own catalog. The local
  // layer runs in the desktop app and is not in the API, so its catalog rows stay.
  platform.useTools.set((catalog) => [
    ...tools.map((t) => {
      const id = `${t.layer}.${t.tool}`;
      const known = catalog.find((c) => c.id === id);
      return {
        ...known,
        id,
        layer: t.layer,
        name: t.tool,
        about: t.description,
        kind: known?.kind ?? "act",
        on: t.enabled,
      };
    }),
    ...catalog.filter((c) => c.layer === "local"),
  ]);
  const connectionById = new Map(hubConnections.map((h) => [h.id, h]));
  const connectionOf = (principal: string) =>
    principal.startsWith("connection|") ? connectionById.get(principal.slice("connection|".length)) : undefined;
  const placeNames = new Map(
    projects.flatMap((p, i) =>
      envs[i]!.map((e) => [e.id, { label: `${p.name} (${e.name})`, production: e.production }] as const),
    ),
  );
  const accessOf = (h: (typeof hubConnections)[number]) => ({
    connection: h.id,
    levels: h.levels,
    places: h.places.map((pl) => ({
      project: pl.project_id,
      environment: pl.environment_id,
      label: placeNames.get(pl.environment_id)?.label ?? "An environment you cannot open",
      production: placeNames.get(pl.environment_id)?.production ?? false,
    })),
    mine: !!viewer?.email && h.user_email === viewer.email,
  });
  platform.useClients.set(
    clients
      .filter((c) => !c.revoked_at)
      .map((c) => ({
        id: c.id,
        app: platform.APPS.find((a) => a === c.client_name) ?? "Other",
        // The client's own name when it is not one the console has a logo for.
        ...(c.client_name.trim() && !(platform.APPS as readonly string[]).includes(c.client_name)
          ? { name: c.client_name.trim() }
          : {}),
        host: "",
        layer: c.layer,
        // On the agent layer the principal is the agent's id: show the agent's name. An app authorized on the
        // Authorize page is `connection|<id>`: show the person it acts for.
        as:
          c.layer === "agent"
            ? (agentName.get(c.principal) ?? c.principal)
            : (connectionOf(c.principal)?.user_email ?? c.principal),
        ...(connectionOf(c.principal) ? { access: accessOf(connectionOf(c.principal)!) } : {}),
        last: secs(c.last_seen_at),
      })),
  );
  // The gateway's request log is the ledger's relay events; Bindings counts each binding's use
  // from it. shortcut: the log holds the events loaded with the page (the newest 100), not the whole ledger.
  const secretName = new Map(seed.secrets.map((x) => [x.id, x.name]));
  const reqs = requestsFrom(
    audit.items,
    (a) => agentName.get(a) ?? a,
    (x) => secretName.get(x) ?? "A removed secret",
  );
  gateway.useReqs.set(reqs);
  platform.useNotices.set((notices ?? { items: [] }).items.map(toNotice));
  platform.useAnnouncements.set(announcements ? toAnnouncements(announcements) : []);
  platform.useAnnouncementsSeen.set(announcements?.seen_at ? secs(announcements.seen_at) : null);
  platform.useChannels.set([]);
  setApi(client);
  followNotices();
  if (me?.live_updates === "stream") startLive((signal) => client.openLiveStream(signal));
  else if (me?.live_updates === "ticket" && paid.openLive) startLive(paid.openLive);
  else stopLive();
}
