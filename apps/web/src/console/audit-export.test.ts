import { expect, test } from "vitest";
import type { AuditEvent } from "@locksmith/control-plane-client";
import { buildAuditExport, chainBreak, GENESIS } from "./audit-export";

const ev = (seq: number, prev: string, digest: string): AuditEvent => ({
  seq,
  id: `id-${seq}`,
  at: "2026-12-01T00:00:00Z",
  kind: "agent.created",
  category: "gateway",
  actor: "user:u1",
  target: "agent:a1",
  outcome: "ok",
  attrs: {},
  prev_digest: prev,
  digest,
});
const d = (n: number) => String(n).repeat(64).slice(0, 64);
const chain = [ev(1, GENESIS, d(1)), ev(2, d(1), d(2)), ev(3, d(2), d(3))];

test("a chain links when each event names the digest before it, from the genesis digest", () => {
  expect(chainBreak(chain)).toBeNull();
  expect(chainBreak([chain[0]!, ev(2, d(9), d(2))])).toBe(2);
  expect(chainBreak([chain[0]!, chain[2]!])).toBe(3); // a missing event
  expect(chainBreak([ev(2, d(1), d(2))])).toBe(2); // does not start at 1
});

test("the export is a header line then every event oldest first, with the signed checkpoint", () => {
  const checkpoint = {
    seq: 3,
    digest: d(3),
    at: "2026-12-01T00:00:00Z",
    key_id: "audit-checkpoint:1",
    signature: "ab",
    signed_message: "AA==",
  };
  const out = buildAuditExport(
    "o1",
    [...chain].reverse(),
    { head_seq: 3, latest_checkpoint: checkpoint },
    new Date("2026-12-03T10:00:00Z"),
  );
  expect(out.name).toBe("locksmith-audit-o1-2026-12-03.jsonl");
  expect(out.broken).toBeNull();
  const lines = out.text
    .trimEnd()
    .split("\n")
    .map((l) => JSON.parse(l));
  expect(lines[0]).toEqual({
    type: "locksmith.audit-export",
    version: 1,
    org_id: "o1",
    exported_at: "2026-12-03T10:00:00.000Z",
    events: 3,
    head_seq: 3,
    latest_checkpoint: checkpoint,
    chain_links_ok: true,
  });
  expect(lines.slice(1).map((l) => [l.type, l.seq, l.prev_digest])).toEqual([
    ["event", 1, GENESIS],
    ["event", 2, d(1)],
    ["event", 3, d(2)],
  ]);
});

test("a broken chain is still exported, and says where it breaks", () => {
  const out = buildAuditExport("o1", [chain[0]!, ev(2, d(7), d(2))], null, new Date());
  expect(out.broken).toBe(2);
  expect(JSON.parse(out.text.split("\n")[0]!)).toMatchObject({ chain_links_ok: false, latest_checkpoint: null });
});
