import { cleanup, render, screen } from "@testing-library/react";
import { createElement } from "react";
import { afterEach, expect, test } from "vitest";
import { paid } from "./paid";
import { PlanContext } from "./plans";
import { Paid } from "./Settings";

afterEach(() => {
  cleanup();
  delete paid.pages["settings/sso"];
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
  const ws = { name: "Acme", org: true } as unknown as Parameters<typeof Settings>[0]["ws"];
  render(createElement(Settings, { tab: "general", ws, say: () => {} }));
  fireEvent.change(screen.getByLabelText("Name"), { target: { value: " " } });
  expect(screen.getByText("The workspace needs a name.")).toBeTruthy();
  expect((screen.getByRole("button", { name: "Save changes" }) as HTMLButtonElement).disabled).toBe(true);
});

test("General lists deleted projects for those who manage the workspace, and the paid build opens them", async () => {
  const { Settings } = await import("./Settings");
  const ws = { name: "Acme", org: true } as unknown as Parameters<typeof Settings>[0]["ws"];
  paid.pages["settings/recovery"] = ({ action }: { action: string }) => createElement("button", null, action);
  try {
    render(
      createElement(
        PlanContext.Provider,
        { value: "Team" },
        createElement(Settings, { tab: "general", ws, say: () => {} }),
      ),
    );
    expect(screen.getByText("Deleted projects")).toBeTruthy();
    expect(screen.getByRole("button", { name: "View" })).toBeTruthy();
    cleanup();
    render(
      createElement(
        PlanContext.Provider,
        { value: "Team" },
        createElement(Settings, { tab: "general", ws, say: () => {}, canManage: false }),
      ),
    );
    expect(screen.queryByText("Deleted projects")).toBeNull();
  } finally {
    delete paid.pages["settings/recovery"];
  }
});
