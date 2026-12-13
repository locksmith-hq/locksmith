import { expect, test } from "vitest";
import { docsUrl } from "./docs";

test("each topic links to its docs page, with the section when it has one", () => {
  expect(docsUrl("grants")).toMatch(/\/agent-gateway\/agent-policy\/$/);
  expect(docsUrl("scim")).toMatch(/\/self-hosting\/single-sign-on\/#scim-provisioning$/);
});
