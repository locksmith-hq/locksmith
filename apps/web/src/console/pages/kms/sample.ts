// Sample keys, clients and activity.
import { opLabel, type Op, type Spec } from "../kms-live-data";
import { DAY, MIN, NOW, type IconName } from "../../kit";
import { connections } from "../../data";

const NOT_ALLOWED = (op: Op) => `Not allowed to ${opLabel(op).toLowerCase()} with this key`;
export const DISABLED = "Key is disabled";
/** What the sample's plan allows and used this month. */
export const PLAN = { keys: 25, operations: 41_230, operationsLimit: 100_000 };

interface Version {
  n: number;
  created: number;
}
export interface Key {
  id: string;
  name: string;
  /** One of the key types the KMS really makes (./kms-live-data.ts). */
  spec: Spec;
  versions: Version[];
  every: number | null;
  enabled: boolean;
  deleteAt: number | null;
}
const v = (n: number, daysAgo: number): Version => ({ n, created: NOW - daysAgo * DAY });
const key = (
  id: string,
  name: string,
  spec: Spec,
  versions: Version[],
  every: number | null,
  enabled = true,
  deleteAt: number | null = null,
): Key => ({ id, name, spec, versions, every, enabled, deleteAt });
export const KEYS: Key[] = [
  key("key_7f3a", "customer-data", "aes-256-gcm", [v(3, 21), v(2, 111), v(1, 201)], 90),
  key("key_2c91", "invoice-signing", "ed25519+ml-dsa-65", [v(2, 40), v(1, 220)], 180),
  key("key_b04e", "backup-archive", "aes-256-gcm", [v(1, 150)], null),
  key("key_5d18", "session-tokens", "hmac-sha-256", [v(5, 41), v(4, 71), v(3, 101)], 30),
  key("key_e6a2", "webhook-signing", "ml-dsa-65", [v(2, 75), v(1, 300)], null),
  key("key_91cd", "pii-vault", "aes-256-gcm", [v(4, 95), v(3, 185), v(2, 275), v(1, 365)], 90),
  key("key_3b77", "legacy-export", "x-wing", [v(1, 520)], null, false),
  key("key_a8f0", "old-license-signing", "ed25519", [v(2, 400), v(1, 700)], null, false, NOW + 5 * DAY),
  key("key_c412", "release-signing", "ml-dsa-87", [v(2, 40), v(1, 405)], 365),
  key("key_77e1", "partner-envelopes", "x-wing", [v(2, 170), v(1, 350)], 180),
  key("key_0d5b", "api-request-mac", "hmac-sha-256", [v(3, 80), v(2, 170), v(1, 260)], 90),
  key("key_f29c", "firmware-signing", "ml-dsa-87", [v(1, 230)], null),
  key("key_48aa", "audit-export", "aes-256-gcm", [v(6, 3), v(5, 33), v(4, 63)], 30),
  key("key_6e03", "mobile-attestation", "ed25519", [v(1, 120)], 365),
  key("key_d8b6", "search-index", "aes-256-gcm", [v(2, 60), v(1, 150)], 90),
];

export type Kind = "Service" | "CI job" | "AI agent";
export interface Client {
  name: string;
  kind: Kind;
  about: string;
  icon: IconName;
  perms: Record<string, Op[]>;
}
export const KIND_ICON: Record<Kind, IconName> = { Service: "s_window", "CI job": "run", "AI agent": "s_spark" };
const client = (name: string, kind: Kind, about: string, icon: IconName, perms: Record<string, Op[]>): Client => ({
  name,
  kind,
  about,
  icon,
  perms,
});
export const CLIENTS: Client[] = [
  client("billing-service", "Service", "Issues and stores invoices", "s_window", {
    "customer-data": ["encrypt", "decrypt"],
    "invoice-signing": ["sign"],
    "pii-vault": ["decrypt"],
  }),
  client("checkout-api", "Service", "Customer checkout and sessions", "http", {
    "customer-data": ["encrypt", "decrypt"],
    "session-tokens": ["generate_mac", "verify_mac"],
    "pii-vault": ["encrypt"],
  }),
  client("webhook-relay", "Service", "Sends signed events to partners", "relay", { "webhook-signing": ["sign"] }),
  client("partner-gateway", "Service", "Opens files partners send in", "relay", {
    "partner-envelopes": ["decrypt"],
  }),
  client("mobile-api", "Service", "Backend of the mobile apps", "http", {
    "mobile-attestation": ["verify"],
    "api-request-mac": ["generate_mac", "verify_mac"],
  }),
  client("search-indexer", "Service", "Builds the encrypted search index", "db", {
    "search-index": ["encrypt", "decrypt", "generate_data_key"],
  }),
  client("nightly-backup", "CI job", "Encrypts database dumps every night", "run", { "backup-archive": ["encrypt"] }),
  client("ci-deploy", "CI job", "GitHub Actions deploy job", "s_terminal", {
    "invoice-signing": ["verify"],
    "webhook-signing": ["verify"],
  }),
  client("release-pipeline", "CI job", "Signs release builds", "git", {
    "release-signing": ["sign"],
    "firmware-signing": ["sign"],
  }),
  client("audit-exporter", "CI job", "Ships the audit log to cold storage", "doc", { "audit-export": ["encrypt"] }),
  client("codex-billing", "AI agent", "Codex working on the billing service", "s_code", {
    "invoice-signing": ["verify"],
  }),
  client("review-bot", "AI agent", "Pull request reviewer", "s_spark", {}),
];

/** One line of the log. `op` lines are requests from a client; `admin` lines are changes made in the console. */
export interface Entry {
  at: number;
  kind: "op" | "admin";
  client: string;
  op?: Op;
  key: string;
  ver?: number;
  why?: string;
  text?: string;
  about?: string;
}
const e = (m: number, client: string, op: Op, key: string, ver: number, why?: string): Entry => ({
  at: NOW - m * MIN,
  kind: "op",
  client,
  op,
  key,
  ver,
  why,
});
const a = (m: number, text: string, key: string, about?: string): Entry => ({
  at: NOW - m * MIN,
  kind: "admin",
  client: "You",
  text,
  key,
  about,
});
/** The steady work of the last two weeks: who, what, on which key and version, and how many times a day. */
const ROUTINE: [client: string, op: Op, key: string, ver: number, perDay: number][] = [
  ["checkout-api", "encrypt", "customer-data", 3, 2],
  ["checkout-api", "decrypt", "customer-data", 3, 3],
  ["checkout-api", "generate_mac", "session-tokens", 5, 3],
  ["checkout-api", "verify_mac", "session-tokens", 5, 2],
  ["billing-service", "sign", "invoice-signing", 2, 2],
  ["billing-service", "decrypt", "pii-vault", 4, 1],
  ["webhook-relay", "sign", "webhook-signing", 2, 2],
  ["nightly-backup", "encrypt", "backup-archive", 1, 1],
  ["partner-gateway", "decrypt", "partner-envelopes", 2, 1],
  ["mobile-api", "verify", "mobile-attestation", 1, 2],
  ["mobile-api", "generate_mac", "api-request-mac", 3, 1],
  ["search-indexer", "generate_data_key", "search-index", 2, 1],
  ["audit-exporter", "encrypt", "audit-export", 6, 1],
];
const routine = ROUTINE.flatMap(([c, op, k, ver, per], i) =>
  Array.from({ length: 14 }, (_, d) =>
    // A little more on some days than others, the same on every load.
    Array.from({ length: Math.max(0, per + ((d * 7 + i * 3) % 3) - 1) }, (_, j) =>
      e(d * 1440 + ((i * 97 + j * 331 + d * 53) % 1380) + 3, c, op, k, ver),
    ),
  ).flat(),
);
export const LOG: Entry[] = [
  e(0.5, "checkout-api", "generate_mac", "session-tokens", 5),
  e(1, "checkout-api", "decrypt", "customer-data", 3),
  e(4, "review-bot", "sign", "invoice-signing", 2, NOT_ALLOWED("sign")),
  e(6, "codex-billing", "verify", "invoice-signing", 2),
  e(31, "checkout-api", "decrypt", "legacy-export", 1, DISABLED),
  e(180, "ci-deploy", "sign", "webhook-signing", 2, NOT_ALLOWED("sign")),
  e(300, "billing-service", "sign", "old-license-signing", 2, DISABLED),
  e(420, "review-bot", "decrypt", "customer-data", 3, NOT_ALLOWED("decrypt")),
  e(1500, "ci-deploy", "verify", "invoice-signing", 2),
  e(2100, "release-pipeline", "sign", "release-signing", 2),
  e(3000, "mobile-api", "verify", "invoice-signing", 2, NOT_ALLOWED("verify")),
  e(4400, "release-pipeline", "sign", "firmware-signing", 1),
  e(7300, "partner-gateway", "encrypt", "partner-envelopes", 2, NOT_ALLOWED("encrypt")),
  a(1000, "Allowed verify on invoice-signing for codex-billing", "invoice-signing"),
  a(2880, "Scheduled old-license-signing for deletion in 7 days", "old-license-signing"),
  a(4320, "Rotated audit-export to version 6", "audit-export"),
  a(8640, "Added client release-pipeline. It can use no keys yet.", ""),
  a(8650, "Allowed sign on release-signing for release-pipeline", "release-signing"),
  e(41 * 1440, "checkout-api", "decrypt", "legacy-export", 1),
  a(41 * 1440 + 5, "Disabled legacy-export", "legacy-export"),
  e(88 * 1440, "billing-service", "sign", "old-license-signing", 2),
  ...routine,
].sort((x, y) => y.at - x.at);

export interface Cfg {
  rotation: number;
  wait: number;
  root: string;
  aws: string;
}
export const CFG: Cfg = {
  rotation: 90,
  wait: 7,
  root: "Locksmith-managed",
  aws: connections.find((c) => c.provider === "AWS")?.name ?? "",
};
export const ROTATIONS: [number, string][] = [
  [30, "Every 30 days"],
  [90, "Every 90 days"],
  [180, "Every 180 days"],
  [365, "Every 365 days"],
  [0, "Manual only"],
];
