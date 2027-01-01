import { afterAll, beforeAll, expect, test, vi } from "vitest";
import { pausesAbove, saidOf } from "./pauses";

const at = (day: number, hour: number, minute: number) => new Date(2026, 4, day, hour, minute).getTime();
const now = at(12, 18, 0);
const plain = (s: string) => s.replace(/\u202f/g, " ");

const real = Date.prototype.toLocaleString;
beforeAll(() => {
  vi.spyOn(Date.prototype, "toLocaleString").mockImplementation(function (this: Date, _, options) {
    return real.call(this, "en-US", options);
  });
});
afterAll(() => vi.restoreAllMocks());

test.each([
  ["today", [[12, 14, 4, 12, 16, 40]], "Not recorded from 2:04 PM to 4:40 PM."],
  ["into today", [[11, 23, 0, 12, 9, 5]], "Not recorded from May 11, 11:00 PM to May 12, 9:05 AM."],
  ["under a minute", [[12, 14, 4, 12, 14, 4]], "Not recorded for a moment at 2:04 PM."],
  [
    "several",
    [
      [12, 14, 4, 12, 16, 40],
      [12, 9, 0, 12, 10, 0],
    ],
    "Not recorded 2 times from 9:00 AM to 4:40 PM.",
  ],
] as [string, number[][], string][])("%s", (_, times, said) => {
  const pauses = times.map(([a, b, c, d, e, f]) => ({ from: at(a!, b!, c!), to: at(d!, e!, f!) }));
  expect(plain(saidOf(pauses, now))).toBe(said);
});

test("each stands once, above the first row that ended before it, also when a row further down goes on", () => {
  const row = (key: string, hour: number) => ({ key, last_at: new Date(at(12, hour, 0)).toISOString() });
  const [a, b, c] = [9, 11, 7].map((h) => ({ from: at(12, h, 0), to: at(12, h, 30) }));
  const above = pausesAbove([row("new", 12), row("old", 8), row("goes-on", 13)], [a!, b!, c!]);
  expect([...above]).toEqual([["old", [a, b]]]);
  expect(pausesAbove([row("new", 12)]).size).toBe(0);
});
