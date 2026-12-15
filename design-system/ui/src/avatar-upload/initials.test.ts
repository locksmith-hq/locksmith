import assert from "node:assert/strict";
import { test } from "node:test";
import { initials } from "./initials.ts";

test("initials: first letters of the first and last words, at most two, upper case", () => {
  assert.equal(initials("Dana Levi"), "DL");
  assert.equal(initials("dana@acme.example"), "D");
  assert.equal(initials("acme-api"), "AA");
  assert.equal(initials("Ana María de la Cruz"), "AC");
});

test("initials: brackets and other marks are skipped, never shown", () => {
  assert.equal(initials("Postgres (orders)"), "PO");
  assert.equal(initials("[staging] api"), "SA");
  assert.equal(initials("(  )"), "?");
  assert.equal(initials(""), "?");
  assert.equal(initials("3scale gateway"), "3G");
});
