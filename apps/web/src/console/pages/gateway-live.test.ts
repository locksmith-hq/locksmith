import { expect, test } from "vitest";
import type { AuditEvent } from "@locksmith/control-plane-client";
import { attrValue, requestsFrom } from "./gateway-live";

const ev = (over: Partial<AuditEvent>): AuditEvent => ({
  seq: 1,
  id: "e",
  at: "2026-12-02T00:00:00Z",
  kind: "relay.outcome",
  category: "gateway",
  actor: "agent:a1",
  target: "secret:s1",
  outcome: "ok",
  attrs: {},
  prev_digest: "",
  digest: "",
  ...over,
});
/** The API types `attrs` as an opaque object; the ledger fills it with type-tagged values. */
const A = (x: object) => x as AuditEvent["attrs"];
const name = (m: Record<string, string>) => (id: string) => m[id] ?? id;

test("attributes are unwrapped from their type tag", () => {
  expect(attrValue(ev({ attrs: A({ host: { host: "a.example" }, status: { int: 200 } }) }), "host")).toBe("a.example");
  expect(attrValue(ev({ attrs: A({ status: { int: 200 } }) }), "status")).toBe(200);
  expect(attrValue(ev({ attrs: {} }), "host")).toBeUndefined();
});

test("the request log is the relay events, newest first, by agent and secret name", () => {
  const reqs = requestsFrom(
    [
      ev({ id: "1", attrs: A({ host: { host: "api.example.com" } }) }),
      ev({ id: "2", at: "2026-12-02T01:00:00Z", kind: "relay.denied", outcome: "no_grant" }),
      ev({ id: "3", kind: "relay.attempt", outcome: "pending" }), // the outcome event is the request
      ev({ id: "4", kind: "relay.outcome", outcome: "upstream_error" }), // failed upstream: not a relayed call
      ev({ id: "5", kind: "agent.created", actor: "user:u1", target: "agent:a1" }),
      ev({ id: "6", kind: "git.fetch", attrs: A({ host: { host: "github.com" } }), at: "2026-12-01T00:00:00Z" }),
    ],
    name({ a1: "ci" }),
    name({ s1: "DB_URL" }),
  );
  expect(reqs.map((r) => [r.id, r.host, r.agent, r.name, r.result])).toEqual([
    ["2", "", "ci", "DB_URL", "Blocked"],
    ["1", "api.example.com", "ci", "DB_URL", "Allowed"],
    ["6", "github.com", "ci", "DB_URL", "Allowed"],
  ]);
});

test("a relay attempt closed as refused is a blocked request, never an allowed one", () => {
  // A production key's first-use pin refused after the attempt was written: its outcome event is `denied`.
  const reqs = requestsFrom(
    [ev({ id: "1", outcome: "denied" }), ev({ id: "2", outcome: "no_grant", at: "2026-12-02T01:00:00Z" })],
    name({ a1: "ci" }),
    name({ s1: "DB_URL" }),
  );
  expect(reqs.map((r) => [r.id, r.result])).toEqual([
    ["2", "Blocked"],
    ["1", "Blocked"],
  ]);
});
