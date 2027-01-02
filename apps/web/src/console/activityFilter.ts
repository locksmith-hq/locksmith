// The names of events, and the filters on the activity log.
import type { AuditCategory, AuditFilter } from "@locksmith/control-plane-client";
import { AGENT_TYPE } from "./agentName";
import type { Agent, Event, Member, Secret } from "./data";
import type { FilterValue } from "@locksmith-hq/ui/filter-bar";
import { personOf } from "./Sessions";
import { NOW } from "./time";

/** What a ledger code means, in words. A code missing here is shown as it is. */
const KIND_LABEL: Record<string, string> = {
  "relay.attempt": "Secret use started",
  "relay.outcome": "Secret used",
  "relay.denied": "Secret use refused",
  "credential.issued": "Short-lived credential issued",
  "git.fetch": "Git fetch",
  "git.push": "Git push",
  "git.denied": "Git access refused",
  "aws.credentials.issued": "AWS credentials issued",
  "aws.credentials.denied": "AWS credentials refused",
  "gcp.credentials.issued": "Google Cloud credentials issued",
  "gcp.credentials.denied": "Google Cloud credentials refused",
  "ssh.login.signed": "SSH login signed",
  "ssh.login.denied": "SSH login refused",
  "db.session.opened": "Database session opened",
  "db.session.closed": "Database session closed",
  "db.session.denied": "Database session refused",
  "mcp.call": "MCP tool called",
  "mcp.upstream_call": "Upstream MCP tool called",
  "mcp.upstream_outcome": "Upstream MCP tool answered",
  "mcp.input_required": "Upstream MCP tool asked the user",
  "mcp.input_answered": "User answered an upstream MCP tool",
  "mcp.skill_load": "Upstream MCP skill loaded",
  "mcp.skill_file_read": "Upstream MCP skill file read",
  "mcp.server_added": "MCP server added",
  "mcp.server_changed": "MCP server changed",
  "mcp.server_removed": "MCP server removed",
  "mcp.account_connected": "Signed in to MCP server",
  "mcp.account_removed": "MCP server account disconnected",
  "mcp.server_checked": "MCP server connection checked",
  "mcp.server_needs_attention": "MCP server needs attention",
  "mcp.server_reconnected": "MCP server connected again",
  "mcp.tool_reviewed": "MCP tool reviewed",
  "mcp.rule_added": "MCP access rule added",
  "mcp.rule_removed": "MCP access rule removed",
  "mcp.steward_changed": "MCP server stewards changed",
  "mcp.request_opened": "MCP access requested",
  "mcp.request_decided": "MCP access request decided",
  "agent.sign_in_ending": "Agent sign-in ends soon",
  "org.agent_sign_in_changed": "Agent sign-in length changed",
  "org.agent_idle_changed": "Agent idle sign-out changed",
  "org.agent_hooks_changed": "Agent hooks requirement changed",
  "org.credential_days_changed": "Agent identity credential length changed",
  "api_key.created": "API key created",
  "api_key.replaced": "API key replaced",
  "api_key.revoked": "API key revoked",
  "api_key.reported": "Found API key revoked",
  "api_key.settings_changed": "API key rules changed",
  "api_key.shortened": "API key ends sooner",
  "api_key.ending": "API key ends soon",
  "mcp.issuer_revoke": "MCP client sign-in revoked",
  "secret.created": "Secret created",
  "secret.renamed": "Secret renamed",
  "secret.version_created": "Secret value saved",
  "secret.read": "Secret read by a service account",
  "secret.exported": "Secret exported",
  "secret.deleted": "Secret deleted",
  "secret.change_requested": "Secret change sent for approval",
  "secret.change_decided": "Secret change decided",
  "secret.change_approval_given": "Secret change approval given",
  "secret.change_bypassed": "Secret change approval bypassed",
  "grant.created": "Access granted",
  "grant.revoked": "Access revoked",
  "access_request.opened": "Access asked for",
  "access_request.sent": "Access request sent on",
  "access_request.decided": "Access request answered",
  "access_request.ended": "Requested access ended early",
  "agent.limited": "Agent limits changed",
  "agent.approval_requested": "Agent asked for approval",
  "agent.approval_decided": "Agent approval decided",
  "agent.approval_given": "Agent approval given, more needed",
  "grant.limited": "Access limits changed",
  "agent.created": "Agent created",
  "agent.deleted": "Agent deleted",
  "agent.rotated": "Agent credential rotated",
  "agent.blocked": "Agent blocked",
  "agent.unblocked": "Agent unblocked",
  "agent.refused": "Agent refused while paused",
  "agent.quarantined": "Agent blocked by a security alert",
  "recorder.added": "Computer added to Agent Audit",
  "recorder.stopped": "Recordings from a computer stopped",
  "recorder.quiet": "No contact from a computer for a week",
  "recorder_key.added": "Enrollment key added",
  "recorder_key.stopped": "Enrollment key stopped",
  "recording.read": "Recording opened",
  "recording.secret_read": "Secrets read by an agent",
  "recording.changed": "Recording changed on its computer",
  "recording.cut": "Recorder stopped while an agent worked",
  "recording.expired": "Recording expired",
  "session.revoked": "Session ended",
  "auth.sign_in": "Signed in",
  "auth.sign_out": "Signed out",
  "auth.verify_failed": "Sign-in refused",
  "auth.identity_linked": "Sign-in method added",
  "auth.email_code.sent": "2FA code sent",
  "auth.email_code.passed": "2FA code entered",
  "auth.email_code.failed": "2FA code used up by wrong tries",
  "auth.email_code.switched": "2FA setting changed",
  "auth.authenticator.added": "Authenticator app added",
  "auth.authenticator.removed": "Authenticator app removed",
  "auth.authenticator.passed": "Authenticator app code entered",
  "auth.authenticator.failed": "Authenticator app locked after wrong codes",
  "auth.device.added": "New device signed in",
  "auth.device.signed_out": "Other devices signed out",
  "auth.recovery_code.used": "Recovery code used",
  "auth.sign_in_pass.given": "Sign-in pass given",
  "auth.password_reset.link_made": "Password reset link made",
  "auth.password_reset.emailed": "Password reset link emailed",
  "auth.password_reset.done": "Password reset",
  "member.invited": "Member invited",
  "member.role_changed": "Member role changed",
  "member.custom_role_changed": "Custom role of a member changed",
  "member.permission_refused": "Change refused: no permission",
  "member.removed": "Member removed",
  "member.manager_changed": "Manager of a user changed",
  "member.managers_synced": "Managers updated by SCIM provisioning",
  "member.agents_blocked": "Member's agents blocked",
  "member.agents_unblocked": "Member's agents unblocked",
  "member.left": "Member left",
  "invite.accepted": "Invite accepted",
  "invite.revoked": "Invite cancelled",
  "share.created": "Share link made",
  "share.opened": "Share link opened",
  "share.revoked": "Share link revoked",
  "kubernetes.cluster_added": "Kubernetes cluster added",
  "kubernetes.cluster_removed": "Kubernetes cluster removed",
  "kubernetes.delivered": "Secret pulled by a Kubernetes cluster",
  "scan.source_added": "Repository added to secret scanning",
  "scan.source_removed": "Repository removed from secret scanning",
  "scan.finding_decided": "Secret scanning finding reviewed",
  "scan.settings_changed": "Secret scanning settings changed",
  "scan.stored_secret_found": "Secret in use found by a scan",
  "certificate_authority.created": "Certificate authority made",
  "certificate_authority.activated": "Certificate authority activated",
  "certificate_authority.disabled": "Certificate authority turned off",
  "certificate.issued": "Certificate issued",
  "certificate.revoked": "Certificate revoked",
  "certificate.expiring": "Certificate expires soon",
  "integration.connection_created": "Connection added",
  "integration.connection_changed": "Connection changed",
  "integration.connection_shared": "Connection shared with a project",
  "integration.connection_unshared": "Connection no longer shared with a project",
  "integration.connection_deleted": "Connection removed",
  "integration.github_app_setup_started": "GitHub App setup started",
  "integration.sync_created": "Sync added",
  "integration.sync_changed": "Sync changed",
  "integration.sync_deleted": "Sync removed",
  "integration.sync_ran": "Sync ran",
  "integration.sync_imported": "Keys imported from a sync",
  "integration.sync_failing": "Sync failing",
  "secret.synced": "Secret sent by a sync",
  "kms.key_created": "Key created",
  "kms.key_changed": "Key changed",
  "kms.key_rotated": "Key rotated",
  "kms.key_deletion_scheduled": "Key deletion scheduled",
  "kms.key_deletion_cancelled": "Key deletion cancelled",
  "kms.defaults_changed": "KMS defaults changed",
  "kms.grant_given": "Key given to an agent",
  "kms.grant_changed": "Agent's key access changed",
  "kms.grant_removed": "Agent's key access removed",
  "kms.used": "Key used",
  "org.created": "Workspace created",
  "org.renamed": "Workspace renamed",
  "org.sign_in_rules_changed": "Sign-in rules changed",
  "org.sign_in_rules_reset": "Sign-in rules reset on the server",
  "org.deleted": "Workspace deleted",
  "org.restored": "Workspace restored",
  "org.erased": "Workspace erased",
  "org.linked": "Linked to a main workspace",
  "org.linked_workspace_added": "Linked workspace added",
  "org.linked_workspace_owner_invited": "Owner of a linked workspace invited",
  "org.linked_workspace_without_owner": "Linked workspace left without an owner",
  "org.linked_workspace_sign_in_changed": "Own identity provider of a linked workspace changed",
  "org.linked_sign_in_rules_changed": "Sign-in rules for linked workspaces changed",
  "org.linked_workspace_groups_changed": "Directory groups of a linked workspace changed",
  "org.linked_directory_user_added": "User added from a directory group",
  "org.linked_workspace_owner_appointed": "Owner of a linked workspace appointed",
  "org.linked_workspace_suspended": "Linked workspace suspended",
  "org.linked_workspace_resumed": "Linked workspace resumed",
  "org.linked_activity_viewed": "Activity viewed by the main workspace",
  "org.link_requested": "Link to a main workspace requested",
  "org.link_declined": "Link to a main workspace declined",
  "org.linked_workspace_unlinked": "Linked workspace unlinked",
  "org.unlink_requested": "Unlinking from the main workspace requested",
  "org.unlinked": "Unlinked from the main workspace",
  "org.domain_added": "Domain added",
  "org.domain_verified": "Domain verified",
  "org.domain_unverified": "Domain no longer verified",
  "org.domain_removed": "Domain removed",
  "org.member_joined_by_sso": "User joined by single sign-on",
  "org.ip_allowlist_changed": "IP allowlist changed",
  "org.ip_allowlist_refused": "Refused by the IP allowlist",
  "org.ip_allowlist_reset": "IP allowlist turned off by the operator",
  "sso.connection_added": "Single sign-on connection added",
  "sso.connection_changed": "Single sign-on connection changed",
  "sso.connection_removed": "Single sign-on connection removed",
  "sso.settings_changed": "Single sign-on settings changed",
  "sso.needs_attention": "Single sign-on needs attention",
  "sso.issue_dismissed": "Single sign-on issue dismissed",
  "scim.token.created": "SCIM token made",
  "scim.token.revoked": "SCIM token revoked",
  "scim.user.provisioned": "User added by SCIM provisioning",
  "scim.user.updated": "User changed by SCIM provisioning",
  "scim.user.deactivated": "User turned off by SCIM provisioning",
  "scim.group.changed": "Group changed by SCIM provisioning",
  "scim.settings.changed": "SCIM provisioning settings changed",
  "scim.user.unlinked": "User unlinked from the directory",
  "scim.group.linked": "Group linked to the directory",
  "scim.group.unlinked": "Group unlinked from the directory",
  "scim.needs_attention": "SCIM provisioning needs attention",
  "scim.issue.dismissed": "SCIM provisioning issue dismissed",
  "scim.removed": "SCIM provisioning removed",
  "licence.uploaded": "Licence added",
  "decoy.created": "Decoy secret made",
  "honey.triggered": "Decoy secret touched",
  "security.alert": "Security alert",
  "security.rules_changed": "Security alert rules changed",
  "security.hook_added": "Security hook added",
  "security.hook_removed": "Security hook removed",
  "workload_identity.created": "Workload identity added",
  "workload_identity.deleted": "Workload identity removed",
  "workload_identity.exchanged": "Machine token exchanged",
  "workload_identity.denied": "Machine token refused",
  "project.created": "Project created",
  "project.renamed": "Project renamed",
  "project.deleted": "Project deleted",
  "project.restore_previewed": "Project restore previewed",
  "project.restored": "Project restored",
  "environment.created": "Environment added",
  "environment.changed": "Environment changed",
  "environment.tagged_production": "Environment tagged production",
  "environment.untagged_production": "Production tag removed",
  "environment.approval_on": "Approval for secret changes turned on",
  "environment.approval_off": "Approval for secret changes turned off",
  "environment.approvers_set": "Approvers chosen",
  "environment.agent_approvers_set": "Agent approvers chosen",
  "environment.approval_policy_set": "Approval policy changed",
  "environment.agent_limits_set": "Agent limits of an environment changed",
  "environment.comparison_set": "Comparison of an environment changed",
  "environment.deleted": "Environment removed",
  "binding.created": "Binding added",
  "binding.updated": "Binding changed",
  "binding.deleted": "Binding removed",
  "binding.pinned": "Binding set on first use",
  "binding.tested": "Database user tested",
  "agents.paused": "Agents paused",
  "agents.resumed": "Agents resumed",
  "workspace.held": "Workspace activity paused",
  "workspace.released": "Workspace activity resumed",
  "workspace.export_requested": "Workspace export requested",
  "workspace.export_approved": "Workspace export approved",
  "workspace.export_denied": "Workspace export declined",
  "service_account.created": "Service account created",
  "service_account.renamed": "Service account renamed",
  "service_account.paused": "Service account paused",
  "service_account.resumed": "Service account resumed",
  "service_account.deleted": "Service account deleted",
  "service_account.access_changed": "Service account access changed",
  "service_account.trust_added": "Service account sign-in added",
  "service_account.trust_removed": "Service account sign-in removed",
  "service_account.read_given": "Service account given secrets to read",
  "service_account.read_removed": "Service account's access to secrets removed",
  "service_account.signed_in": "Service account signed in",
  "service_account.sign_in_refused": "Service account sign-in refused",
  "service_account.read_refused": "Service account refused a secret",
  "workload.login": "Workload identity signed in",
  "access_grant.given": "Secret access given",
  "access_grant.changed": "Secret access changed",
  "access_grant.removed": "Secret access removed",
  "restriction.changed": "Secret restriction changed",
  "policy.changed": "Agent policy changed",
  "production_access.given": "Production access given",
  "production_access.removed": "Production access removed",
  "group.created": "Group created",
  "group.changed": "Group changed",
  "group.deleted": "Group deleted",
  "role.created": "Custom role created",
  "role.changed": "Custom role changed",
  "role.deleted": "Custom role deleted",
  "group.member_added": "User added to group",
  "group.member_removed": "User removed from group",
  "group.member_role_changed": "Group role changed",
  "group.archived": "Group archived",
  "group.restored": "Group restored",
  "project_role.set": "Project role set",
  "project_role.removed": "Project role removed",
  "notification.rules_changed": "Notification rules changed",
  "notification.delivery_failed": "Notification not delivered",
  "audit_stream.added": "Audit stream added",
  "audit_stream.changed": "Audit stream changed",
  "audit_stream.removed": "Audit stream removed",
  "audit_stream.sent": "Audit events streamed",
  "audit_stream.failing": "Audit stream failing",
  "audit_stream.paused": "Audit stream paused",
  "audit_stream.recovered": "Audit stream working again",
  "notification_channel.added": "Alert channel connected",
  "notification_channel.changed": "Alert channel changed",
  "notification_channel.removed": "Alert channel removed",
  "notification_channel.tested": "Test message sent to alert channel",
  "notification_channel.failing": "Alert channel failing",
  "notification_channel.paused": "Alert channel paused",
  "notification_channel.recovered": "Alert channel working again",
  "dynamic_secret.created": "Dynamic secret added",
  "dynamic_secret.changed": "Dynamic secret changed",
  "dynamic_secret.deleted": "Dynamic secret deleted",
  "lease.started": "Dynamic secret lease started",
  "lease.ended": "Dynamic secret lease ended",
  "lease.cleanup_failed": "Dynamic secret lease cleanup failed",
  "rotation.created": "Rotation added",
  "rotation.changed": "Rotation changed",
  "rotation.deleted": "Rotation deleted",
  "rotation.succeeded": "Secret rotated",
  "rotation.failed": "Rotation failed",
  "rotation.old_value_ended": "Old value ended",
  "rotation.old_value_kept": "Old value still works",
  "rotation.due": "Secret due for rotation",
  "diagnostics.logs_exported": "Logs exported",
  "diagnostics.logs_viewed": "Logs viewed",
};

/**
 * The Event filter: a group of codes each, in the area of the console it belongs to. `relay.*` is every code under
 * `relay.`. Which area a code is in is the server's call (`category`); these groups only narrow inside one.
 */
export const EVENT_GROUPS: [label: string, kinds: string[], area: AuditCategory][] = [
  ["Secret changes", ["secret.*", "dynamic_secret.*", "rotation.*"], "secrets"],
  ["Access to secrets", ["access_grant.*", "restriction.*"], "secrets"],
  ["Share links", ["share.*"], "secrets"],
  [
    "Secret use by agents",
    ["relay.*", "credential.*", "git.*", "aws.*", "gcp.*", "ssh.*", "db.*", "lease.*"],
    "gateway",
  ],
  ["MCP servers and tool calls", ["mcp.*"], "gateway"],
  ["Grants", ["grant.*"], "gateway"],
  ["Agents", ["agent.*", "agents.*", "member.agents_blocked", "member.agents_unblocked"], "gateway"],
  ["Sessions", ["session.*"], "gateway"],
  ["Agent Audit", ["recorder.*", "recorder_key.*", "recording.*"], "gateway"],
  ["Bindings", ["binding.*"], "gateway"],
  ["Policies", ["policy.*", "production_access.*"], "gateway"],
  ["Machine identities", ["workload.*", "workload_identity.*"], "gateway"],
  ["Service accounts", ["service_account.*"], "gateway"],
  ["Sign-ins", ["auth.*"], "workspace"],
  ["Certificates", ["certificate_authority.*", "certificate.*"], "workspace"],
  [
    "Users and invites",
    ["member.invited", "member.role_changed", "member.manager_changed", "member.removed", "member.left", "invite.*"],
    "workspace",
  ],
  [
    "Groups and roles",
    ["group.*", "project_role.*", "role.*", "member.custom_role_changed", "member.permission_refused"],
    "workspace",
  ],
  [
    "Single sign-on and SCIM provisioning",
    ["sso.*", "scim.*", "org.member_joined_by_sso", "member.managers_synced"],
    "workspace",
  ],
  ["Security watch", ["decoy.*", "honey.*", "security.*"], "workspace"],
  ["Licence", ["licence.*"], "workspace"],
  [
    "Workspace",
    [
      "org.*",
      "project.*",
      "environment.*",
      "notification.*",
      "notification_channel.*",
      "audit_stream.*",
      "diagnostics.*",
    ],
    "workspace",
  ],
];

export const OUTCOMES: [label: string, result: "ok" | "failed" | "pending"][] = [
  ["Allowed", "ok"],
  ["Refused or failed", "failed"],
  ["In progress", "pending"],
];
export const ACTOR_TYPES: [label: string, type: "user" | "agent" | "serviceaccount" | "service"][] = [
  ["Users", "user"],
  ["Agents", "agent"],
  ["Service accounts", "serviceaccount"],
  ["Locksmith", "service"],
];
export const AGENT_TYPES = AGENT_TYPE;
/** The When filter: a window ending now, in seconds. */
export const WINDOWS: [label: string, secs: number][] = [
  ["Last hour", 3600],
  ["Last 24 hours", 86_400],
  ["Last 7 days", 7 * 86_400],
  ["Last 30 days", 30 * 86_400],
];

/** What the console knows to turn picked names into ledger ids. */
export interface Lookup {
  agents: Agent[];
  members: Member[];
  secrets: Secret[];
  agentIds: (name: string) => string[];
  memberIds: (email: string) => string[];
  projectIds: (name: string) => string[];
  envIds: (name: string, projects: readonly string[]) => string[];
}

/** What is picked: the filter bar's value, the search text, and the projects the page is limited to. */
export interface Picks {
  f: FilterValue;
  q: string;
  /** The projects in scope: one inside a project, the ones a user can open in Secret Management. Empty: all. */
  scope?: string[];
  /** The area of the console the page shows; the server returns only its events. Absent: every area. */
  area?: AuditCategory;
}

const typeOf = (a: Agent) => a.profile?.type ?? (a.icon === "s_claude" ? "person" : "agent_identity");
export const clientOf = (a: Agent) => a.profile?.product || "Unknown";
const pick = (f: FilterValue, k: string) => f[k] ?? [];
const intersect = (a: Set<string> | null, b: Set<string>) => (a ? new Set([...a].filter((x) => b.has(x))) : b);

/**
 * The server filter for the picks, or `null` when nothing can match (two filters on who acted that share nobody).
 * Filters on who acted (person, agent, agent type, client) each name a set of actors, and an event's actor must be in
 * all of them; a person's set is the person and the agents they connected.
 */
export function auditFilterOf(p: Picks, l: Lookup, now = Date.now() / 1000): AuditFilter | null {
  const { f } = p;
  let actors: Set<string> | null = null;
  const agentRefs = (as: Agent[]) => as.flatMap((a) => l.agentIds(a.name).map((id) => `agent:${id}`));
  if (pick(f, "person").length)
    actors = intersect(
      actors,
      new Set(
        pick(f, "person").flatMap((email) => [
          ...l.memberIds(email).map((id) => `user:${id}`),
          ...agentRefs(l.agents.filter((a) => personOf(a) === email)),
        ]),
      ),
    );
  if (pick(f, "agent").length)
    actors = intersect(actors, new Set(agentRefs(l.agents.filter((a) => pick(f, "agent").includes(a.name)))));
  if (pick(f, "agentType").length)
    actors = intersect(
      actors,
      new Set(agentRefs(l.agents.filter((a) => pick(f, "agentType").includes(AGENT_TYPES[typeOf(a)])))),
    );
  if (pick(f, "client").length)
    actors = intersect(actors, new Set(agentRefs(l.agents.filter((a) => pick(f, "client").includes(clientOf(a))))));
  if (actors && actors.size === 0) return null;

  const scope = p.scope ?? [];
  const picked = pick(f, "project").filter((x) => !scope.length || scope.includes(x));
  if (pick(f, "project").length && !picked.length) return null;
  const projects = picked.length ? picked : scope;
  const projectIds = projects.flatMap(l.projectIds);
  if (projects.length && !projectIds.length) return null;
  const envIds = pick(f, "env").flatMap((e) => l.envIds(e, projects));
  if (pick(f, "env").length && !envIds.length) return null;
  const targets = pick(f, "secret").flatMap((name) =>
    l.secrets
      .filter((s) => s.name === name && (!projects.length || projects.includes(s.project)))
      .map((s) => `secret:${s.id}`),
  );
  if (pick(f, "secret").length && !targets.length) return null;
  const win = WINDOWS.find(([w]) => w === pick(f, "when")[0])?.[1];

  const out: AuditFilter = {};
  if (p.area) out.category = [p.area];
  if (actors) out.actor = [...actors].sort();
  const kinds = EVENT_GROUPS.filter(([g]) => pick(f, "event").includes(g)).flatMap(([, k]) => k);
  if (kinds.length) out.kind = kinds;
  const types = ACTOR_TYPES.filter(([t]) => pick(f, "by").includes(t)).map(([, v]) => v);
  if (types.length) out.actor_type = types;
  const results = OUTCOMES.filter(([o]) => pick(f, "outcome").includes(o)).map(([, v]) => v);
  if (results.length) out.result = results;
  if (projectIds.length) out.project = projectIds;
  if (envIds.length) out.environment = envIds;
  if (targets.length) out.target = targets;
  if (win) out.from = new Date((now - win) * 1000).toISOString();
  const q = p.q.trim();
  if (q) out.q = q;
  return out;
}

/** Gateway outcomes that are a policy refusal: nothing was sent (as the gateway's `Outcome::is_denial`). */
export const REFUSALS = new Set(["no_grant", "grants_unavailable", "denied", "denied_address"]);

/**
 * A row's words: the code's label, except that a relay outcome which is not `ok` never reads as "Secret used". A
 * first-use pin the API refused, say, closes its attempt as `denied`: nothing was sent.
 */
export function eventLabel(kind: string, outcome: string): string {
  if (kind === "relay.outcome" && outcome !== "ok" && outcome !== "pending")
    return REFUSALS.has(outcome) ? "Secret use refused" : "Secret use failed";
  if (kind === "recording.secret_read" && outcome !== "ok") return "Agent refused a file with secrets";
  return KIND_LABEL[kind] ?? kind;
}

// Sample events say what happened in words; these are the words of each group.
const SAMPLE_GROUP: Record<string, string> = {
  "Secret used": "Secret use by agents",
  Blocked: "Secret use by agents",
  "Redaction failed": "Secret use by agents",
  "Session started": "Sessions",
  "Session revoked": "Sessions",
  "Access granted": "Grants",
  "Agent enrolled": "Agents",
  "Version added": "Secret changes",
};
const areaOfGroup = (g: string | undefined) => EVENT_GROUPS.find(([x]) => x === g)?.[2] ?? "workspace";

/** The same picks on a sample event (sample events carry names, not ids). */
export function matchesSample(e: Event, p: Picks, l: Pick<Lookup, "agents" | "members">, now = NOW): boolean {
  const { f } = p;
  const [proj, env, rest] = e.target.split("/");
  const agent = l.agents.find((a) => a.name === e.actor);
  const person = l.members.find((m) => m.email.split("@")[0] === e.actor);
  const has = (k: string, v: string | undefined) => !pick(f, k).length || (v !== undefined && pick(f, k).includes(v));
  if (p.area && areaOfGroup(SAMPLE_GROUP[e.label]) !== p.area) return false;
  const scope = p.scope ?? [];
  if (scope.length && !scope.includes(proj!)) return false;
  if (!has("project", proj) || !has("env", env)) return false;
  if (pick(f, "secret").length && !pick(f, "secret").some((s) => rest?.startsWith(s))) return false;
  if (!has("agent", agent?.name)) return false;
  if (pick(f, "person").length && !pick(f, "person").includes(person?.email ?? (agent ? personOf(agent) : "")))
    return false;
  if (!has("agentType", agent && AGENT_TYPES[typeOf(agent)])) return false;
  if (!has("client", agent && clientOf(agent))) return false;
  if (!has("by", person ? "Users" : agent ? "Agents" : "Locksmith")) return false;
  if (!has("event", SAMPLE_GROUP[e.label])) return false;
  const result = e.outcome === "ok" ? "Allowed" : e.outcome === "pending" ? "In progress" : "Refused or failed";
  if (!has("outcome", result)) return false;
  const win = WINDOWS.find(([w]) => w === pick(f, "when")[0])?.[1];
  if (win && e.at < now - win) return false;
  const q = p.q.trim().toLowerCase();
  return !q || [e.label, e.target, e.actor].join(" ").toLowerCase().includes(q);
}
