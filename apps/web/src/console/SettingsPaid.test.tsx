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
