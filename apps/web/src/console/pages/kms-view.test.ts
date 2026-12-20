import { expect, test } from "vitest";
import type { LogRow } from "./kms-live-data";
import {
  PAGE_SIZE,
  clientFilters,
  dailyOps,
  filterClients,
  filterKeys,
  filterLog,
  keyFilters,
  keySummary,
  logFilters,
  pageItems,
  paginate,
  rotationOf,
  type KeyView,
} from "./kms-view";

const DAY = 86_400;
// Local noon, so "today" has room on both sides in any time zone.
const NOW = new Date(2026, 11, 12, 12).getTime() / 1000;

test("a page holds ten rows by default, and a page past the end shows the last one", () => {
  const rows = Array.from({ length: 23 }, (_, i) => i + 1);
  expect(PAGE_SIZE).toBe(10);
  expect(paginate(rows, 1)).toMatchObject({ page: 1, pages: 3, from: 1, to: 10, total: 23 });
  expect(paginate(rows, 3).rows).toEqual([21, 22, 23]);
  expect(paginate(rows, 9)).toMatchObject({ page: 3, from: 21, to: 23 });
  expect(paginate(rows, 0).page).toBe(1);
  expect(paginate(rows, 2, 25)).toMatchObject({ page: 1, pages: 1, to: 23 });
  expect(paginate([], 1)).toMatchObject({ rows: [], page: 1, pages: 1, from: 0, to: 0, total: 0 });
});

test("the pager shows the ends and the pages around the current one, with gaps", () => {
  expect(pageItems(1, 1)).toEqual([1]);
  expect(pageItems(1, 3)).toEqual([1, 2, 3]);
  expect(pageItems(5, 10)).toEqual([1, "gap", 4, 5, 6, "gap", 10]);
  // A gap of one page shows that page instead.
  expect(pageItems(3, 10)).toEqual([1, 2, 3, 4, "gap", 10]);
  expect(pageItems(10, 10)).toEqual([1, "gap", 9, 10]);
});

const k = (name: string, spec: string, over: Partial<KeyView> = {}): KeyView => ({
  name,
  spec,
  status: "enabled",
  due: null,
  ...over,
});
const keys = [
  k("orders", "aes-256-gcm", { project: "shop", due: NOW - 2 * DAY }),
  k("releases", "ed25519", { project: "build", due: NOW + 5 * DAY }),
  k("tokens", "hmac-sha-256", { project: "shop", due: NOW + 60 * DAY }),
  k("old", "ml-dsa-65", { project: "shop", status: "pending_deletion", due: NOW - 9 * DAY }),
];

test("the keys list offers only filters some key matches, and a project filter only across projects", () => {
  const f = keyFilters(keys);
  expect(f.map((x) => x.key)).toEqual(["type", "usage", "status", "project"]);
  expect(f.find((x) => x.key === "status")!.options).toEqual(["Enabled", "Scheduled for deletion"]);
  expect(keyFilters(keys.filter((x) => x.project === "shop")).map((x) => x.key)).not.toContain("project");
  expect(keyFilters([]).length).toBe(0);
});

test("keys match on every word of the search and every filter", () => {
  const names = (q: string, picks = {}) => filterKeys(keys, q, picks).map((x) => x.name);
  expect(names("")).toEqual(["orders", "releases", "tokens", "old"]);
  expect(names("ED25519")).toEqual(["releases"]);
  expect(names("shop hmac")).toEqual(["tokens"]);
  expect(names("", { usage: ["Sign and verify"], status: ["Enabled"] })).toEqual(["releases"]);
  expect(names("", { type: ["AES-256-GCM", "HMAC-SHA-256"], project: ["shop"] })).toEqual(["orders", "tokens"]);
});

test("with the time given, keys filter on a late or near rotation, the stat strip's counts", () => {
  const f = keyFilters(keys, NOW);
  expect(f.find((x) => x.key === "rotation")!.options).toEqual(["Overdue", "Due within 14 days"]);
  expect(keyFilters([keys[2]!], NOW).map((x) => x.key)).not.toContain("rotation");
  const names = (picks: Record<string, string[]>) => filterKeys(keys, "", picks, NOW).map((x) => x.name);
  expect(names({ rotation: ["Overdue"] })).toEqual(["orders"]);
  expect(names({ rotation: ["Overdue", "Due within 14 days"] })).toEqual(["orders", "releases"]);
});

test("the summary counts enabled keys and those whose rotation is late or near", () => {
  expect(rotationOf(keys[0]!, NOW)).toBe("overdue");
  expect(rotationOf(keys[1]!, NOW)).toBe("soon");
  expect(rotationOf(keys[2]!, NOW)).toBeNull();
  // A key waiting for deletion is not rotated, however late.
  expect(rotationOf(keys[3]!, NOW)).toBeNull();
  expect(keySummary(keys, NOW)).toEqual({ total: 4, enabled: 3, overdue: 1, soon: 1 });
  expect(keySummary([], NOW).enabled).toBe(0);
});

const row = (over: Partial<LogRow>): LogRow => ({
  id: String(Math.random()),
  at: NOW - 60,
  by: "agent",
  who: "ci",
  action: "Encrypt",
  op: "encrypt",
  keyId: "k1",
  key: "orders",
  result: "ok",
  ...over,
});
const log = [
  row({ id: "1" }),
  row({ id: "2", at: NOW - 2 * 3600, result: "denied", why: "The agent has no access to this key", op: "sign" }),
  row({ id: "3", at: NOW - 3 * DAY, who: "billing", keyId: "k2", key: "invoices", op: "decrypt" }),
  row({ id: "4", at: NOW - 20 * DAY, by: "person", who: "ana@example.com", action: "Rotated to v3", op: undefined }),
  row({ id: "5", at: NOW - DAY / 2, result: "error", keyId: "gone", key: "" }),
];

test("the log's filters name results, operations, keys and clients that occur", () => {
  const f = logFilters(log, { client: "Agent" });
  expect(f.map((x) => [x.key, x.label])).toEqual([
    ["result", "Result"],
    ["op", "Operation"],
    ["key", "Key"],
    ["client", "Agent"],
    ["when", "When"],
  ]);
  expect(f[0]!.options).toEqual(["OK", "Denied", "Failed"]);
  expect(f[1]!.options).toEqual(["Decrypt", "Encrypt", "Key or access change", "Sign"]);
  // A key that is gone is named by its id.
  expect(f[2]!.options).toEqual(["gone", "invoices", "orders"]);
  expect(f[3]!.options).toEqual(["billing", "ci"]);
  expect(f[4]!.single).toBe(true);
  expect(logFilters(log, { keys: false }).map((x) => x.key)).not.toContain("key");
});

test("the log narrows by search, result, operation, key, client and time window", () => {
  const ids = (q: string, picks = {}) => filterLog(log, q, picks, NOW).map((r) => r.id);
  expect(ids("")).toEqual(["1", "2", "3", "4", "5"]);
  expect(ids("no access")).toEqual(["2"]);
  expect(ids("", { result: ["Denied", "Failed"] })).toEqual(["2", "5"]);
  expect(ids("", { op: ["Key or access change"] })).toEqual(["4"]);
  expect(ids("", { key: ["invoices"] })).toEqual(["3"]);
  // A person's change is nobody's use, so a client filter leaves it out.
  expect(ids("", { client: ["ci"] })).toEqual(["1", "2", "5"]);
  expect(ids("", { when: ["Last hour"] })).toEqual(["1"]);
  expect(ids("", { when: ["Last 24 hours"] })).toEqual(["1", "2", "5"]);
  expect(ids("", { when: ["Last 7 days"] })).toEqual(["1", "2", "3", "5"]);
  expect(ids("", { when: ["Any time"] }).length).toBe(5);
});

test("operations per day count uses only, by local day, oldest first, and can keep one key's", () => {
  const days = dailyOps(log, NOW, 7);
  expect(days.length).toBe(7);
  expect(days.map((d) => d.ago)).toEqual([6, 5, 4, 3, 2, 1, 0]);
  expect(days[6]).toMatchObject({ day: new Date(2026, 11, 12).getTime() / 1000, ok: 1, refused: 2 });
  expect(days[3]).toMatchObject({ ok: 1, refused: 0 });
  // The person's change 20 days ago is neither a use nor in the window.
  expect(days.reduce((n, d) => n + d.ok + d.refused, 0)).toBe(4);
  expect(dailyOps(log, NOW, 7, "k2").map((d) => d.ok)).toEqual([0, 0, 0, 1, 0, 0, 0]);
  // A row from the future (a clock ahead of ours) is left out rather than counted on a wrong day.
  expect(dailyOps([row({ at: NOW + 2 * DAY })], NOW, 7).every((d) => d.ok === 0)).toBe(true);
});

test("clients filter by kind only when there are several kinds, and by whether they may use a key", () => {
  const clients = [
    { name: "ci", kind: "CI job", keys: 2, about: "Deploys" },
    { name: "bot", kind: "AI agent", keys: 0 },
    { name: "api", kind: "Service", keys: 1, about: "Checkout" },
  ];
  expect(clientFilters(clients).map((f) => f.key)).toEqual(["kind", "access"]);
  expect(clientFilters(clients.map((c) => ({ ...c, kind: "Agent" }))).map((f) => f.key)).toEqual(["access"]);
  const names = (q: string, picks = {}) => filterClients(clients, q, picks).map((c) => c.name);
  expect(names("checkout")).toEqual(["api"]);
  expect(names("", { access: ["No key access"] })).toEqual(["bot"]);
  expect(names("", { kind: ["CI job", "Service"], access: ["Has key access"] })).toEqual(["ci", "api"]);
});
