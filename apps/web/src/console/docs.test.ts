import { expect, test } from "vitest";
import { docsFor } from "./docs";

test("a page gets the docs of its longest matching address, and a page with none gets no chip", () => {
  expect(docsFor("#/access/grants/ci-deploy")).toMatch(/\/agent-gateway\/agent-policy\/$/);
  expect(docsFor("#/access/agents")).toMatch(/\/agent-gateway\/how-it-works\/$/);
  expect(docsFor("#/settings/scim")).toMatch(/\/self-hosting\/single-sign-on\/#scim-provisioning$/);
  expect(docsFor("#/secretsx")).toBeUndefined();
  expect(docsFor("#/notifications")).toBeUndefined();
});
