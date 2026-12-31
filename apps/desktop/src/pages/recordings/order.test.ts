import { expect, test } from "vitest";
import { inOrder, isStale, ordered } from "./order";

const row = (key: string, last: number, started = 0) => ({
  key,
  last_at: new Date(last).toISOString(),
  started,
  conversation: null,
  computer_id: "rcc_1",
});
const keys = (rows: Parameters<typeof ordered>[0], order: ReturnType<typeof ordered>) =>
  inOrder(rows, order).map((r) => r.key);

const first = [row("a", 10), row("b", 30), row("c", 20)];
const opened = ordered(first, "all");

test("the list opens with the last updated on top, and then no update moves a row", () => {
  expect(keys(first, opened)).toEqual(["b", "c", "a"]);
  const later = [row("a", 99), row("b", 40), row("c", 70)];
  expect(ordered(later, "all", opened)).toBe(opened);
  expect(keys(later, opened)).toEqual(["b", "c", "a"]);
});

test("what begins comes on top, the last one first, and an agent that is started again begins too", () => {
  const now = [...first, row("d", 50), row("e", 60)];
  const next = ordered(now, "all", opened);
  expect(keys(now, next)).toEqual(["e", "d", "b", "c", "a"]);
  const again = [row("a", 80, 75), ...now.slice(1)];
  expect(keys(again, ordered(again, "all", next))).toEqual(["a", "e", "d", "b", "c"]);
});

test("older recordings that are loaded go below, and older runs do not move what is there", () => {
  const more = [row("old", 5), row("older", 2), row("a", 10, -5), ...first.slice(1)];
  expect(keys(more, ordered(more, "all", opened))).toEqual(["b", "c", "a", "old", "older"]);
});

test("one that is gone for a moment comes back to its place, and another list is ordered anew", () => {
  const without = [row("a", 90), row("b", 91)];
  const then = ordered(without, "all", opened);
  expect(keys([...without, row("c", 92)], ordered([...without, row("c", 92)], "all", then))).toEqual(["b", "c", "a"]);
  expect(keys(without, ordered(without, "search", then))).toEqual(["b", "a"]);
  // The first recording of all comes into an empty list.
  expect(keys(without, ordered(without, "all", ordered([], "all")))).toEqual(["b", "a"]);
});

test("while they are held, new ones wait and are counted", () => {
  const now = [row("a", 80, 75), ...first.slice(1), row("d", 50)];
  const held = ordered(now, "all", opened, true);
  expect([held.waiting, keys(now, held)]).toEqual([2, ["b", "c", "a"]]);
  expect(ordered(now, "all", held, true)).toBe(held);
  const next = ordered(now, "all", held);
  expect([next.waiting, keys(now, next)]).toEqual([0, ["a", "d", "b", "c"]]);
});

test("a recording keeps its place when the server gives it another id", () => {
  const named = first.map((r) => ({ ...r, name: `${r.key}.jsonl` }));
  const order = ordered(named, "all");
  const now = named.map((r) => (r.key === "b" ? { ...r, key: "rec_b" } : r));
  expect(keys(now, ordered(now, "all", order))).toEqual(["rec_b", "c", "a"]);
});

test("a row stays where it is when its agent begins a conversation", () => {
  const files = first.map((r) => ({ ...r, name: `${r.key}.jsonl` }));
  const order = ordered(files, "all");
  const talk = { body: "talk", count: 1 };
  const now = files.map((r) =>
    r.key === "c"
      ? {
          ...r,
          key: "rcc_1:talk",
          last_at: row("c", 90).last_at,
          conversation: talk,
          runs: [{ id: r.key, name: r.name }],
        }
      : r,
  );
  const held = ordered(now, "all", order, true);
  expect([held.waiting, keys(now, held)]).toEqual([0, ["b", "rcc_1:talk", "a"]]);
  // A second conversation in the same recording is another row.
  const second = { ...now[2]!, key: "rcc_1:other" };
  const both = [...now, second];
  expect(keys(both, ordered(both, "all", held))).toEqual(["rcc_1:other", "b", "rcc_1:talk", "a"]);
});

test("agents that take turns do not make the order old, a row that is a minute newer than one above it does", () => {
  expect(isStale([row("a", 10_000), row("b", 50_000)])).toBe(false);
  expect(isStale([row("a", 90_000), row("b", 10_000), row("c", 80_000)])).toBe(true);
});
