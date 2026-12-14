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

it("the viewer is the signed-in person's row, never just the first member once the API names them", async () => {
  const { account, members, viewer } = await import("./data");
  const saved = { userId: account.userId, email: account.email };
  const rows = members.splice(0, members.length);
  try {
    members.push(
      { name: "Ada", email: "ada@x", role: "Owner", team: "", id: "u1" },
      { name: "Bo", email: "bo@x", role: "Member", team: "", id: "u2" },
    );
    account.userId = undefined;
    account.email = undefined;
    expect(viewer()?.name).toBe("Ada");
    account.userId = "u2";
    expect(viewer()?.name).toBe("Bo");
    account.userId = undefined;
    account.email = "bo@x";
    expect(viewer()?.name).toBe("Bo");
    account.email = "someone-else@x";
    expect(viewer()).toBeUndefined();
  } finally {
    members.splice(0, members.length, ...rows);
    Object.assign(account, saved);
  }
});
