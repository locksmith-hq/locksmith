// The words for what happened: who, what and where, from the ids in an event.
import type { AuditEvent } from "@locksmith/control-plane-client";
import * as seed from "../data";
import { agentNameOf, apiNameOf, ids, secs } from "./ids";
import { ADMIN_PAUSE } from "../holds";
import { currentOrg } from "./orgs";

export const toEvent = (e: AuditEvent): seed.Event => ({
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
