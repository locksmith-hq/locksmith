// What the KMS really offers (key specs and their operations), and the
// KMS activity log built from audit events. Pure, so the shapes are tested without a control plane. The specs follow
// `crates/ls-kms/src/spec.rs`; the sample pages use them too, so sample data never shows a key type we do not have.
import type { AuditEvent } from "@locksmith/control-plane-client";
import { attrValue } from "./gateway-live";

export type Op =
  | "encrypt"
  | "decrypt"
  | "generate_data_key"
  | "re_encrypt"
  | "sign"
  | "verify"
  | "generate_mac"
  | "verify_mac";
/** Every operation, in the order the API lists them. */
const OPS: readonly Op[] = [
  "encrypt",
  "decrypt",
  "generate_data_key",
  "re_encrypt",
  "sign",
  "verify",
  "generate_mac",
  "verify_mac",
];
const OP_LABEL: Record<Op, string> = {
  encrypt: "Encrypt",
  decrypt: "Decrypt",
  generate_data_key: "Data key",
  re_encrypt: "Re-encrypt",
  sign: "Sign",
  verify: "Verify",
  generate_mac: "Make MAC",
  verify_mac: "Check MAC",
};
export const opLabel = (op: string) => OP_LABEL[op as Op] ?? op;

export type Usage = "encrypt_decrypt" | "mac" | "sign_verify";
export const USAGE_LABEL: Record<Usage, string> = {
  encrypt_decrypt: "Encrypt and decrypt",
  mac: "Message authentication",
  sign_verify: "Sign and verify",
};
const USAGE_OPS: Record<Usage, Op[]> = {
  encrypt_decrypt: ["encrypt", "decrypt", "generate_data_key", "re_encrypt"],
  mac: ["generate_mac", "verify_mac"],
  sign_verify: ["sign", "verify"],
};
/** What an older, non-primary version is still good for. */
export const OLD_VERSION: Record<Usage, string> = {
  encrypt_decrypt: "Decrypt only",
  mac: "Check only",
  sign_verify: "Verify only",
};

/** What the versions before the current one still do, once a key is rotated. */
export const ROTATED: Record<Usage, string> = {
  encrypt_decrypt: "Older versions still open what they protected.",
  mac: "Older versions still check the codes they made.",
  sign_verify: "Signatures made with older versions can still be verified.",
};

/** The Versions tab, by what the key does: what new and older versions are for, and what retiring one means. */
export const VERSION_WORDS: Record<Usage, { intro: string; current: string; retired: string; retire: string }> = {
  encrypt_decrypt: {
    intro:
      "New data always uses the current version. Older versions are kept only to decrypt what they already protected",
    current: "Current: new data uses this version.",
    retired: "Retired: data it protected can no longer be read.",
    retire: "can never be read again.",
  },
  mac: {
    intro:
      "New codes always use the current version. Older versions are kept only to check the codes they already made",
    current: "Current: new codes use this version.",
    retired: "Retired: codes it made can no longer be checked.",
    retire: "can never be checked again.",
  },
  sign_verify: {
    intro:
      "New signatures always use the current version. Older versions are kept only to verify the signatures they already made",
    current: "Current: new signatures use this version.",
    retired: "Retired: Locksmith no longer verifies signatures it made.",
    retire: "will no longer verify in Locksmith.",
  },
};

export type Spec =
  | "aes-256-gcm"
  | "hmac-sha-256"
  | "x-wing"
  | "ml-dsa-65"
  | "ml-dsa-87"
  | "ed25519+ml-dsa-65"
  | "ed25519"
  | "ecdsa-p256"
  | "rsa-3072";
export interface SpecInfo {
  spec: Spec;
  name: string;
  usage: Usage;
  about: string;
}
/** The key types the KMS makes, in the order the create form offers them. `aes-256-gcm` is the default. */
export const SPECS: readonly SpecInfo[] = [
  {
    spec: "aes-256-gcm",
    name: "AES-256-GCM",
    usage: "encrypt_decrypt",
    about: "Encrypt and decrypt data, and make data keys.",
  },
  {
    spec: "x-wing",
    name: "X-Wing (ML-KEM-768 + X25519)",
    usage: "encrypt_decrypt",
    about: "Anyone with the public key encrypts; only Locksmith decrypts.",
  },
  {
    spec: "ed25519+ml-dsa-65",
    name: "Ed25519 + ML-DSA-65",
    usage: "sign_verify",
    about: "Both signatures over the same message; a check needs both.",
  },
  {
    spec: "ml-dsa-65",
    name: "ML-DSA-65",
    usage: "sign_verify",
    about: "Signatures to the FIPS 204 standard.",
  },
  {
    spec: "ml-dsa-87",
    name: "ML-DSA-87",
    usage: "sign_verify",
    about: "FIPS 204 signatures at the highest security level.",
  },
  {
    spec: "hmac-sha-256",
    name: "HMAC-SHA-256",
    usage: "mac",
    about: "Make and check message authentication codes.",
  },
  {
    spec: "ed25519",
    name: "Ed25519",
    usage: "sign_verify",
    about: "Signatures for systems that only check Ed25519.",
  },
  {
    spec: "ecdsa-p256",
    name: "ECDSA P-256",
    usage: "sign_verify",
    about: "ES256 signatures, for systems that only check ECDSA.",
  },
  {
    spec: "rsa-3072",
    name: "RSA 3072",
    usage: "sign_verify",
    about: "RS256 signatures, for systems that only check RSA.",
  },
];
export const DEFAULT_SPEC: Spec = "aes-256-gcm";
/** A spec's facts; an unknown spec (a newer API) reads as itself with no operations. */
export const specInfo = (spec: string): SpecInfo =>
  SPECS.find((s) => s.spec === spec) ?? {
    spec: spec as Spec,
    name: spec,
    usage: "encrypt_decrypt",
    about: "",
  };
export const specOps = (spec: string): Op[] =>
  SPECS.some((s) => s.spec === spec) ? USAGE_OPS[specInfo(spec).usage] : [];
/** `ops` in the API's order, keeping only those in `allowed`. */
export const orderOps = (ops: readonly string[], allowed: readonly string[] = OPS) =>
  OPS.filter((o) => ops.includes(o) && allowed.includes(o));

/** Why the gateway refused or failed an operation (`KmsUseReason`), in words. */
const REASON: Record<string, string> = {
  no_grant: "The agent has no access to this key",
  operation_not_allowed: "The agent's access does not include this operation",
  key_disabled: "Key is disabled",
  key_pending_deletion: "Key is scheduled for deletion",
  version_retired: "The data was made with a retired version",
  bad_input: "The request was not valid",
  integrity: "The data did not check out",
  key_service: "The key service did not answer",
  operations_limit: "The plan's monthly operations are used up",
};

/** One line of the KMS log. */
export interface LogRow {
  id: string;
  /** Unix seconds. */
  at: number;
  /** `agent` for a use, else who changed the key or grant. */
  by: "agent" | "person" | "service";
  who: string;
  /** The operation for a use, else what was done. */
  action: string;
  /** For a use: the operation as the API names it. */
  op?: string;
  keyId: string;
  /** The key's name, or "" when it is not among the keys read (another project, or gone). */
  key: string;
  version?: number;
  /** For grant events: the agent the grant is for. */
  about?: string;
  result: "ok" | "denied" | "error";
  why?: string;
}

const CHANGE: Record<string, string> = {
  "kms.key_created": "Created the key",
  "kms.key_rotated": "Rotated the key",
  "kms.key_deletion_scheduled": "Scheduled deletion",
  "kms.key_deletion_cancelled": "Cancelled deletion",
  "kms.defaults_changed": "Changed the defaults for new keys",
  "kms.grant_given": "Gave access",
  "kms.grant_changed": "Changed access",
  "kms.grant_removed": "Removed access",
};

/** What a `kms.key_changed` event changed: on/off, retired versions, or the description or schedule. */
function changed(e: AuditEvent): string {
  const state = attrValue(e, "state");
  if (state === "enabled") return "Enabled the key";
  if (state === "disabled") return "Disabled the key";
  const v = attrValue(e, "version");
  if (typeof v === "number") return `Retired versions below v${v}`;
  return "Changed the key";
}

/**
 * The KMS log from audit events (any order), newest first. `kms.used` lines are an agent's operations; the rest are
 * changes to keys and grants. Events of other kinds are left out.
 */
export function kmsLogFrom(
  events: readonly AuditEvent[],
  names: { key: (id: string) => string; ref: (ref: string) => string },
): LogRow[] {
  const out: LogRow[] = [];
  for (const e of events) {
    if (!e.kind.startsWith("kms.")) continue;
    const keyId = String(attrValue(e, "kms_key_id") ?? "");
    const version = attrValue(e, "version");
    const by = e.actor.startsWith("agent:") ? "agent" : e.actor.startsWith("service:") ? "service" : "person";
    const base = { id: e.id, at: Math.floor(Date.parse(e.at) / 1000), by, who: names.ref(e.actor), keyId } as const;
    if (e.kind === "kms.used") {
      const op = attrValue(e, "operation");
      const reason = attrValue(e, "reason");
      const result = e.outcome === "ok" ? "ok" : e.outcome === "error" ? "error" : "denied";
      out.push({
        ...base,
        action: opLabel(typeof op === "string" ? op : ""),
        ...(typeof op === "string" ? { op } : {}),
        key: names.key(keyId),
        ...(typeof version === "number" ? { version } : {}),
        result,
        ...(result === "ok" ? {} : { why: REASON[String(reason)] ?? "Refused" }),
      });
      continue;
    }
    const grant = e.kind.startsWith("kms.grant_");
    const ops = attrValue(e, "operations");
    let action = e.kind === "kms.key_changed" ? changed(e) : (CHANGE[e.kind] ?? e.kind);
    if (grant && typeof ops === "string" && ops && e.kind !== "kms.grant_removed")
      action += `: ${ops.split(",").map(opLabel).join(", ")}`;
    if (e.kind === "kms.key_rotated" && typeof version === "number") action = `Rotated to v${version}`;
    out.push({
      ...base,
      action,
      key: names.key(keyId),
      ...(grant && e.target ? { about: names.ref(e.target) } : {}),
      result: e.outcome === "ok" ? "ok" : "denied",
    });
  }
  return out.sort((a, b) => b.at - a.at);
}

/** The newest successful use of each key, by key id, from log rows. */
export function lastUsedByKey(rows: readonly LogRow[]): Map<string, number> {
  const out = new Map<string, number>();
  for (const r of rows)
    if (r.by === "agent" && r.result === "ok" && (out.get(r.keyId) ?? 0) < r.at) out.set(r.keyId, r.at);
  return out;
}

/** True when the plan caps monthly operations and the workspace used them all: agents' operations are refused. */
export const operationsUsedUp = (u: { operations: number; operationsLimit: number | null } | null | undefined) =>
  !!u && u.operationsLimit !== null && u.operations >= u.operationsLimit;
