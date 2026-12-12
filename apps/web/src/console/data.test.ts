import { describe, expect, it } from "vitest";
import { permissions, selfHostedPermissions } from "./data";

describe("roles table", () => {
  it("drops billing and says workspace on a self-hosted install", () => {
    expect(permissions.some(([, key]) => key === "org.billing")).toBe(true);
    selfHostedPermissions();
    selfHostedPermissions();
    expect(permissions.some(([, key]) => key === "org.billing")).toBe(false);
    expect(permissions.filter(([area]) => area === "Organization")).toEqual([]);
    expect(permissions.find(([, key]) => key === "org.settings")).toEqual([
      "Workspace",
      "org.settings",
      "Change workspace settings",
    ]);
  });
});
