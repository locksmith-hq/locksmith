import { afterEach, expect, test } from "vitest";
import { failure } from "./live";
import { paid, registerPaid } from "./paid";
import { PLAN_LIMIT } from "./plans";

afterEach(() => delete paid.billing);

test("a reached plan limit names the billing page only in a build that has one", () => {
  const limit = Object.assign(new Error("Your plan allows 3 projects."), { problem: { type: PLAN_LIMIT } });
  expect(failure(limit)).toBe("Your plan allows 3 projects.");
  registerPaid({ billing: () => null });
  expect(failure(limit)).toBe("Your plan allows 3 projects. Upgrade to add more (Plan and billing).");
});
