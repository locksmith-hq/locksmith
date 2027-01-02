// Trust of a CI or cloud platform, from the form a user fills in.
import type { AuditEvent, NewWorkloadIdentity, WorkloadCondition } from "./types";

/** The audit views' outcome filter: denials (any denied outcome or a `relay.denied` event) or redaction failures. */
export type AuditOutcomeFilter = "all" | "denied" | "redaction_failed";
export const auditOutcomeMatches = (e: AuditEvent, f: AuditOutcomeFilter): boolean =>
  f === "all" ||
  (f === "denied" ? e.outcome === "denied" || e.kind === "relay.denied" : e.outcome === "redaction_failed");

/** True when a condition value is a trailing-`*` prefix match (broader than an exact match). */
export const isPrefixPattern = (c: WorkloadCondition): boolean => c.pattern.endsWith("*");
export const hasPrefixCondition = (conditions: readonly WorkloadCondition[] = []): boolean =>
  conditions.some(isPrefixPattern);

export type WorkloadPreset = "github" | "kubernetes";
export interface WorkloadForm {
  name: string;
  agentId: string;
  audience: string;
  preset: WorkloadPreset;
  /** Kubernetes only: the cluster's https issuer URL. */
  issuer?: string;
  /** GitHub: owner/repo (pinned subject). */
  repository?: string;
  ref?: string;
  environment?: string;
  /** Kubernetes: compiled to `sub` = `system:serviceaccount:<namespace>:<serviceaccount>`. */
  namespace?: string;
  serviceaccount?: string;
}

/** Builds the create request from a preset form. Carries no token or secret field by construction. */
export function buildWorkloadIdentity(f: WorkloadForm): NewWorkloadIdentity {
  const conditions: WorkloadCondition[] = [];
  const add = (claim: string, pattern?: string) => {
    const v = pattern?.trim();
    if (v) conditions.push({ claim, pattern: v });
  };
  if (f.preset === "github") {
    add("repository", f.repository);
    add("ref", f.ref);
    add("environment", f.environment);
    return {
      name: f.name.trim(),
      agent_id: f.agentId,
      audience: f.audience.trim(),
      issuer_kind: "github",
      conditions,
    };
  }
  const ns = f.namespace?.trim(),
    sa = f.serviceaccount?.trim();
  if (ns && sa) add("sub", `system:serviceaccount:${ns}:${sa}`);
  return {
    name: f.name.trim(),
    agent_id: f.agentId,
    audience: f.audience.trim(),
    issuer_kind: "oidc",
    issuer: f.issuer?.trim(),
    conditions,
  };
}

/** A trusted agent platform as the console's form gives it. */
export interface AgentPlatformForm {
  name: string;
  /** The platform's https issuer URL, the `iss` of the grants it signs. */
  issuer: string;
  /** Optional: only agents of this platform workspace may sign in (the grant's `workspace` claim). */
  workspace?: string;
  /** Your organization's id on the platform (the grant's `tenant` claim). Required when all its customers share `issuer`. */
  organization?: string;
  /** What every new agent of the platform starts with: a whole project (`environmentId` absent) or one environment. */
  access: { projectId: string; environmentId?: string }[];
}

/**
 * Builds the create request for a trusted agent platform (`wag`). It names no agent: each agent of the platform becomes
 * an agent of its own on its first sign-in, with `access` as its starting grants. No audience: the API sets it.
 */
export function buildAgentPlatform(f: AgentPlatformForm): NewWorkloadIdentity {
  const workspace = f.workspace?.trim();
  const organization = f.organization?.trim();
  return {
    name: f.name.trim(),
    issuer_kind: "wag",
    issuer: f.issuer.trim(),
    conditions: [
      ...(organization ? [{ claim: "tenant", pattern: organization }] : []),
      ...(workspace ? [{ claim: "workspace", pattern: workspace }] : []),
    ],
    access: f.access.map((a) =>
      a.environmentId ? { project_id: a.projectId, environment_id: a.environmentId } : { project_id: a.projectId },
    ),
  };
}
