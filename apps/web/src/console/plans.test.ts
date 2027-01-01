import { afterEach, describe, expect, it } from "vitest";
import { gateOf, lacks, livePlan, offersUpgrade, salesLink, setLivePlan } from "./plans";

const entitlements = (id: string, features: string[]) => ({
  plan: { id },
  features,
  limits: { users: null, projects: null },
});

describe("lacks", () => {
  afterEach(() => setLivePlan(null));

  it("follows the catalog's order without an answer from the API", () => {
    expect(lacks("Free", "groups")).toBe(true);
    expect(lacks("Team", "groups")).toBe(false);
    expect(lacks("Team", "dynamic")).toBe(true);
  });

  it("follows the features the API reports for the workspace's plan", () => {
    setLivePlan(entitlements("team", ["groups", "notification_channels"]));
    expect(livePlan.id).toBe("Team");
    expect(lacks("Team", "groups")).toBe(false);
    expect(lacks("Team", "channels")).toBe(false);
    // The catalog puts rotation in Team, but this workspace's plan does not include it: the API would refuse it.
    expect(lacks("Team", "rotation")).toBe(true);
  });

  it("knows a Business workspace, which has more than Team and less than Enterprise", () => {
    expect(lacks("Business", "groups")).toBe(false);
    expect(lacks("Business", "dynamic")).toBe(true);
    for (const f of ["scim", "customRoles", "approvalPolicies", "streaming"] as const) {
      expect(lacks("Team", f)).toBe(true);
      expect(lacks("Business", f)).toBe(false);
    }
    setLivePlan(entitlements("business", ["groups", "scim"]));
    expect(livePlan.id).toBe("Business");
    expect(lacks("Business", "scim")).toBe(false);
    expect(lacks("Business", "linkedWorkspaces")).toBe(true);
  });

  it("keeps a Free workspace locked", () => {
    setLivePlan(entitlements("free", []));
    expect(lacks("Free", "groups")).toBe(true);
    expect(lacks("Free", "approvals")).toBe(true);
  });
});

describe("plan changes and sales contact", () => {
  it("a self-hosted install offers no upgrade and no sales contact", () => {
    const env = { VITE_SINGLE_WORKSPACE: "1", VITE_SALES_URL: "mailto:sales@acme.example" };
    expect(offersUpgrade(env)).toBe(false);
    expect(salesLink(env)).toBeUndefined();
  });

  it("a cloud build offers an upgrade, and Talk to us only with a real address", () => {
    expect(offersUpgrade({})).toBe(true);
    expect(salesLink({})).toBeUndefined();
    expect(salesLink({ VITE_SALES_URL: "javascript:alert(1)" })).toBeUndefined();
    expect(salesLink({ VITE_SALES_URL: "https://acme.example/contact" })).toBe("https://acme.example/contact");
  });
});

describe("gateOf", () => {
  it("gates the security pages at the address the console uses for them", () => {
    expect(gateOf(["app", "scan", "overview"])).toBe("security");
    expect(gateOf(["app", "scan", "decoys"])).toBe("security");
    expect(gateOf(["app", "scan", "detections"])).toBe("security");
    expect(gateOf(["app", "scan", "webhooks"])).toBe("securityResponse");
    expect(gateOf(["app", "scan", "findings"])).toBeUndefined();
    expect(gateOf(["app", "keys", "overview"])).toBeUndefined();
    expect(gateOf(["secrets", "acme-api", "rotation"])).toBe("rotation");
  });
});
