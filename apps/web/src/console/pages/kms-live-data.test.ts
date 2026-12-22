import { expect, test } from "vitest";
import type { AuditEvent } from "@locksmith/control-plane-client";
import { SPECS, kmsLogFrom, lastUsedByKey, operationsUsedUp, orderOps, specInfo, specOps } from "./kms-live-data";

const ev = (over: Partial<AuditEvent>): AuditEvent => ({
  seq: 1,
  id: "e",
  at: "2026-12-02T00:00:00Z",
  kind: "kms.used",
  category: "secrets",
  actor: "agent:a1",
  target: "agent:a1",
  outcome: "ok",
  attrs: {},
  prev_digest: "",
  digest: "",
  ...over,
});
/** The API types `attrs` as an opaque object; the ledger fills it with type-tagged values. */
const A = (x: object) => x as AuditEvent["attrs"];
const names = {
  key: (id: string) => ({ k1: "orders" })[id] ?? "",
  ref: (ref: string) =>
    ({ "agent:a1": "ci", "user:u1": "ana@example.com", "service:kms_rotation": "Locksmith" })[ref] ?? ref,
};

test("the specs are the nine the KMS makes, each with its usage's operations", () => {
  expect(SPECS.map((s) => s.spec).sort()).toEqual(
    [
      "aes-256-gcm",
      "ecdsa-p256",
      "ed25519",
      "ed25519+ml-dsa-65",
      "hmac-sha-256",
      "ml-dsa-65",
      "ml-dsa-87",
      "rsa-3072",
      "x-wing",
    ].sort(),
  );
  expect(specOps("aes-256-gcm")).toEqual(["encrypt", "decrypt", "generate_data_key", "re_encrypt"]);
  expect(specOps("x-wing")).toEqual(["encrypt", "decrypt", "generate_data_key", "re_encrypt"]);
  expect(specOps("hmac-sha-256")).toEqual(["generate_mac", "verify_mac"]);
  expect(specOps("ml-dsa-87")).toEqual(["sign", "verify"]);
  // The copy names algorithms and standards, not marketing words.
  expect(SPECS.map((s) => s.about).join(" ")).not.toMatch(/quantum/i);
  // A spec this console does not know yet offers no operation rather than a wrong one.
  expect(specOps("rsa-4096")).toEqual([]);
  expect(specInfo("rsa-4096").name).toBe("rsa-4096");
});

test("operations come back in the API's order, limited to those allowed", () => {
  expect(orderOps(["verify", "sign", "encrypt"], ["sign", "verify"])).toEqual(["sign", "verify"]);
  expect(orderOps(["re_encrypt", "encrypt"])).toEqual(["encrypt", "re_encrypt"]);
});

test("uses read as the agent's operation; refusals say why; changes say what changed", () => {
  const rows = kmsLogFrom(
    [
      ev({
        id: "1",
        attrs: A({ kms_key_id: { id: "k1" }, operation: { text: "encrypt" }, version: { int: 3 } }),
      }),
      ev({
        id: "2",
        at: "2026-12-02T01:00:00Z",
        outcome: "denied",
        attrs: A({ kms_key_id: { id: "k1" }, operation: { text: "sign" }, reason: { code: "operation_not_allowed" } }),
      }),
      ev({
        id: "3",
        at: "2026-12-01T00:00:00Z",
        kind: "kms.grant_given",
        actor: "user:u1",
        attrs: A({ kms_key_id: { id: "k1" }, operations: { text: "encrypt,decrypt" } }),
      }),
      ev({
        id: "4",
        at: "2026-11-30T00:00:00Z",
        kind: "kms.key_rotated",
        actor: "service:kms_rotation",
        target: "org:o1",
        attrs: A({ kms_key_id: { id: "k1" }, version: { int: 3 } }),
      }),
      ev({
        id: "5",
        at: "2026-11-29T00:00:00Z",
        kind: "kms.key_changed",
        actor: "user:u1",
        target: "org:o1",
        attrs: A({ kms_key_id: { id: "gone" }, state: { text: "disabled" } }),
      }),
      ev({ id: "6", kind: "relay.outcome" }), // not a KMS event
    ],
    names,
  );
  expect(rows.map((r) => [r.id, r.by, r.who, r.action, r.key, r.result, r.why])).toEqual([
    ["2", "agent", "ci", "Sign", "orders", "denied", "The agent's access does not include this operation"],
    ["1", "agent", "ci", "Encrypt", "orders", "ok", undefined],
    ["3", "person", "ana@example.com", "Gave access: Encrypt, Decrypt", "orders", "ok", undefined],
    ["4", "service", "Locksmith", "Rotated to v3", "orders", "ok", undefined],
    ["5", "person", "ana@example.com", "Disabled the key", "", "ok", undefined],
  ]);
  expect(rows[1]).toMatchObject({ op: "encrypt", version: 3 });
  expect(rows[2]!.about).toBe("ci");
});

test("a key's last use is its newest successful operation", () => {
  const rows = kmsLogFrom(
    [
      ev({ id: "1", at: "2026-12-01T00:00:00Z", attrs: A({ kms_key_id: { id: "k1" } }) }),
      ev({ id: "2", at: "2026-12-02T00:00:00Z", attrs: A({ kms_key_id: { id: "k1" } }) }),
      ev({ id: "3", at: "2026-12-03T00:00:00Z", outcome: "denied", attrs: A({ kms_key_id: { id: "k1" } }) }),
    ],
    names,
  );
  expect(lastUsedByKey(rows).get("k1")).toBe(Date.parse("2026-12-02T00:00:00Z") / 1000);
});

test("the operations limit is reached only under a capped plan", () => {
  expect(operationsUsedUp({ operations: 100, operationsLimit: 100 })).toBe(true);
  expect(operationsUsedUp({ operations: 99, operationsLimit: 100 })).toBe(false);
  expect(operationsUsedUp({ operations: 10_000, operationsLimit: null })).toBe(false);
  expect(operationsUsedUp(null)).toBe(false);
});
