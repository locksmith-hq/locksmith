import { expect, test } from "vitest";
import { agentStopper, shownHolds } from "./holds";

const hold = (key: string) => ({ key, reason: `${key} reason` });

test("the admin pause and holds a paid banner explains are left out", () => {
  const items = [hold("admin.agents"), hold("billing.suspension"), hold("security.quarantine"), hold("admin.changes")];
  expect(shownHolds(items).map((h) => h.key)).toEqual(["billing.suspension", "security.quarantine", "admin.changes"]);
  expect(shownHolds(items, ["billing"]).map((h) => h.key)).toEqual(["security.quarantine", "admin.changes"]);
  expect(shownHolds([])).toEqual([]);
});

test("only a hold outside admin.* that stops agents takes Resume away", () => {
  const h = (key: string, stops: string[]) => ({ key, stops });
  expect(agentStopper([h("admin.agents", ["agents"])])).toBeUndefined();
  expect(agentStopper([h("admin.freeze", ["changes", "agents"])])).toBeUndefined();
  expect(agentStopper([h("billing.suspension", ["changes"])])).toBeUndefined();
  expect(agentStopper([h("admin.agents", ["agents"]), h("billing.unpaid", ["agents"])])?.key).toBe("billing.unpaid");
});
