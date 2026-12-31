import assert from "node:assert/strict";
import { test } from "node:test";
import { LEAST, fit, trade } from "./widths.ts";

test("a column gains what the next one loses, and neither gets too narrow", () => {
  assert.deepEqual(trade(["a", "b", "c"], [200, 200, 100], 0, 50, null), { a: 250, b: 150, c: 100 });
  assert.deepEqual(trade(["a", "b"], [200, 200], 0, 900, null), { a: 400 - LEAST, b: LEAST });
  assert.deepEqual(trade(["a", "b"], [200, 200], 0, -900, null), { a: LEAST, b: 400 - LEAST });
  // The last one has no neighbour, and one that is narrower than the least already can still grow.
  assert.deepEqual(trade(["a", "b"], [200, 200], 1, 50, null), { a: 200, b: 200 });
  assert.deepEqual(trade(["a", "b"], [40, 200], 0, 10, null), { a: 50, b: 190 });
});

const whole = (widths: number[]) => widths.map(Math.round);

test("the widths fill the table, and the wide columns give and take the most when the window changes", () => {
  assert.deepEqual(fit(["a", "b"], { a: 300, b: 100 }, 400), [300, 100]);
  assert.deepEqual(whole(fit(["a", "b"], { a: 300, b: 100 }, 800)), [660, 140]);
  assert.deepEqual(whole(fit(["a", "b"], { a: 300, b: 100 }, 300)), [210, 90]);
  assert.deepEqual(whole(fit(["a", "b"], { a: 300, b: 70 }, 150)), [86, LEAST]);
  assert.deepEqual(fit(["a", "b", "c"], { a: 100, b: 100, c: 100 }, 90), [LEAST, LEAST, LEAST]);
});

test("a hidden column keeps its width, and one that nobody resized gets the usual one", () => {
  assert.deepEqual(trade(["a", "b"], [400, 200], 0, 0, { a: 200, b: 100, c: 50 }), { a: 400, b: 200, c: 50 });
  assert.deepEqual(fit(["a", "new", "b"], { a: 300, b: 100 }, 600), [300, 200, 100]);
});
