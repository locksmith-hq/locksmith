import { expect, test } from "vitest";
import { shownHolds } from "./holds";

const hold = (key: string) => ({ key, reason: `${key} reason` });

test("the admin pause and holds a paid banner explains are left out", () => {
  const items = [hold("admin.agents"), hold("billing.suspension"), hold("security.quarantine"), hold("admin.changes")];
  expect(shownHolds(items).map((h) => h.key)).toEqual(["billing.suspension", "security.quarantine", "admin.changes"]);
  expect(shownHolds(items, ["billing"]).map((h) => h.key)).toEqual(["security.quarantine", "admin.changes"]);
  expect(shownHolds([])).toEqual([]);
});
