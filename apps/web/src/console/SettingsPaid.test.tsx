import { cleanup, render, screen } from "@testing-library/react";
import { createElement } from "react";
import { afterEach, expect, test } from "vitest";
import type { Member } from "./data";
import { paid } from "./paid";
import { setPermissions } from "./permissions";
import { PlanContext } from "./plans";
import { Paid } from "./Settings";

afterEach(() => {
  cleanup();
  delete paid.pages["settings/sso"];
  delete paid.pages["settings/scim/row"];
  delete paid.pages["settings/scim/page"];
  delete paid.needs;
  setPermissions(null);
});

const onEnterprise = (feature: "sso" | "scim" | "streaming") =>
  render(
    createElement(PlanContext.Provider, { value: "Enterprise" }, createElement(Paid, { feature, action: "Set up" })),
  );

test("a feature the plan has but this build cannot set up says so, with no dead button", () => {
  onEnterprise("sso");
  expect(screen.getByText("Not available in this version")).toBeTruthy();
  expect(screen.queryByRole("button")).toBeNull();
});

test("a paid build's setup takes the row's place", () => {
  paid.pages["settings/sso"] = ({ action }: { action: string }) => createElement("button", null, action);
  onEnterprise("sso");
  expect(screen.getByRole("button", { name: "Set up" })).toBeTruthy();
});

test("the save bar says why Save is off, whichever tab holds the field", async () => {
  const { fireEvent } = await import("@testing-library/react");
  const { Settings } = await import("./Settings");
  const ws = { name: "Acme" } as unknown as Parameters<typeof Settings>[0]["ws"];
  render(createElement(Settings, { tab: "general", ws, say: () => {} }));
  fireEvent.change(screen.getByLabelText("Name"), { target: { value: " " } });
  expect(screen.getByText("The workspace needs a name.")).toBeTruthy();
  expect((screen.getByRole("button", { name: "Save changes" }) as HTMLButtonElement).disabled).toBe(true);
});

test("a member reads the workspace's name and icon but cannot change them", async () => {
  const { Settings } = await import("./Settings");
  const { live } = await import("./data");
  const ws = { name: "Acme", icon: "data:image/png;base64,AA==" } as unknown as Parameters<typeof Settings>[0]["ws"];
  live.on = true;
  try {
    render(createElement(Settings, { tab: "general", ws, say: () => {}, canEdit: false }));
    expect((screen.getByLabelText("Name") as HTMLInputElement).disabled).toBe(true);
    expect(screen.queryByLabelText("Upload a workspace icon")).toBeNull();
    expect(screen.queryByRole("button", { name: "Remove" })).toBeNull();
    expect(screen.getByText("Your role does not change the name and icon.")).toBeTruthy();
  } finally {
    live.on = false;
  }
});

test("a role that edits the workspace but not its sign-in rules still changes the name and icon", async () => {
  const { Settings } = await import("./Settings");
  const { live } = await import("./data");
  const ws = { name: "Acme" } as unknown as Parameters<typeof Settings>[0]["ws"];
  live.on = true;
  try {
    render(createElement(Settings, { tab: "general", ws, say: () => {}, canEdit: true, canManage: false }));
    expect((screen.getByLabelText("Name") as HTMLInputElement).disabled).toBe(false);
    expect(screen.getByLabelText("Upload a workspace icon")).toBeTruthy();
  } finally {
    live.on = false;
  }
});

test("only a viewer who may delete the workspace sees that card on General", async () => {
  const { Settings } = await import("./Settings");
  const ws = { name: "Acme" } as unknown as Parameters<typeof Settings>[0]["ws"];
  render(createElement(Settings, { tab: "general", ws, say: () => {}, canManage: true }));
  expect(screen.getByLabelText("Name")).toBeTruthy();
  expect(screen.queryByRole("button", { name: "Delete Acme" })).toBeNull();
  cleanup();
  render(createElement(Settings, { tab: "general", ws, say: () => {}, canDelete: true }));
  expect(screen.getByRole("button", { name: "Delete Acme" })).toBeTruthy();
});

test("a paid action in a page header opens the paid build's setup, and on a plan without it leads to the upgrade", async () => {
  const { PaidAction } = await import("./PaidAction");
  paid.pages["settings/recovery"] = ({ action }: { action: string }) => createElement("button", null, action);
  try {
    render(
      createElement(
        PlanContext.Provider,
        { value: "Team" },
        createElement(PaidAction, { feature: "recovery", label: "Deleted projects" }),
      ),
    );
    expect(screen.getByRole("button", { name: "Deleted projects" })).toBeTruthy();
    cleanup();
    render(
      createElement(
        PlanContext.Provider,
        { value: "Free" },
        createElement(PaidAction, { feature: "recovery", label: "Deleted projects" }),
      ),
    );
    // Still found where people look for it, with the plan that has it.
    expect(screen.getByText("Deleted projects")).toBeTruthy();
    expect(screen.getByText("Team")).toBeTruthy();
  } finally {
    delete paid.pages["settings/recovery"];
  }
});

test("a viewer whose role does not open a paid setup does not see it, and one whose role does sees only that", async () => {
  const { Settings } = await import("./Settings");
  const { PaidAction } = await import("./PaidAction");
  const ws = { name: "Acme" } as unknown as Parameters<typeof Settings>[0]["ws"];
  const show = () => {
    cleanup();
    render(createElement(Settings, { tab: "sign-in", ws, say: () => {} }));
    render(createElement(PaidAction, { feature: "recovery", label: "Deleted projects" }));
  };
  paid.needs = {
    "settings/sso": "made.sso",
    "settings/scim": "made.scim",
    "settings/ip-allowlist": "made.list",
    "settings/recovery": "made.recovery",
  };
  setPermissions([]);
  show();
  expect(screen.queryByText("Single sign-on (SSO)")).toBeNull();
  expect(screen.queryByText("Deleted projects")).toBeNull();
  setPermissions(["made.scim", "made.recovery"]);
  show();
  expect(screen.getByText("SCIM provisioning")).toBeTruthy();
  expect(screen.queryByText("Single sign-on (SSO)")).toBeNull();
  expect(screen.queryByText("IP allowlist")).toBeNull();
  expect(screen.getByText("Deleted projects")).toBeTruthy();
});

test("a paid build draws a provider's whole row, unless the plan lacks it", async () => {
  const { Settings } = await import("./Settings");
  const ws = { name: "Acme" } as unknown as Parameters<typeof Settings>[0]["ws"];
  paid.pages["settings/scim/row"] = ({ title }: { title: string }) =>
    createElement("p", null, `${title}: waiting for Okta`);
  const on = (plan: "Enterprise" | "Team") =>
    createElement(
      PlanContext.Provider,
      { value: plan },
      createElement(Settings, { tab: "sign-in", ws, say: () => {} }),
    );
  const { rerender } = render(on("Enterprise"));
  expect(screen.getByRole("heading", { name: "Identity providers" })).toBeTruthy();
  expect(screen.getByText("SCIM provisioning: waiting for Okta")).toBeTruthy();
  rerender(on("Team"));
  expect(screen.queryByText("SCIM provisioning: waiting for Okta")).toBeNull();
  expect(screen.getByText("SCIM provisioning")).toBeTruthy();
});

test("a provider's page opens where the build, the plan and the role have it", async () => {
  const { settingPage } = await import("./setting-page");
  const route = ["settings", "scim", "logs"];
  expect(settingPage(route, "Enterprise")).toBeUndefined();
  const Page = () => null;
  paid.pages["settings/scim/page"] = Page;
  expect(settingPage(route, "Enterprise")).toBe(Page);
  expect(settingPage(["settings", "sso"], "Enterprise")).toBeUndefined();
  expect(settingPage(["members", "scim"], "Enterprise")).toBeUndefined();
  expect(settingPage(route, "Team")).toBeUndefined();
  paid.needs = { "settings/scim": "identity.view" };
  setPermissions([]);
  expect(settingPage(route, "Enterprise")).toBeUndefined();
});

test("a provider's page with no permission named, or seen as another member, is for whoever opens Authentication", async () => {
  const { settingPage } = await import("./setting-page");
  const route = ["settings", "scim"];
  const Page = () => null;
  paid.pages["settings/scim/page"] = Page;
  setPermissions(["members.view"]);
  expect(settingPage(route, "Enterprise")).toBeUndefined();
  setPermissions(["sign_in.rules"]);
  expect(settingPage(route, "Enterprise")).toBe(Page);
  const member = { name: "Sam", email: "sam@example.com", role: "Member" } as Member;
  expect(settingPage(route, "Enterprise", member)).toBeUndefined();
  paid.needs = { "settings/scim": "identity.view" };
  expect(settingPage(route, "Enterprise", member)).toBeUndefined();
});
