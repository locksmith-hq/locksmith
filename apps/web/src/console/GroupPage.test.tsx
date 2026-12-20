import { cleanup, render, screen } from "@testing-library/react";
import { createElement } from "react";
import { afterEach, expect, test } from "vitest";
import { GroupPage } from "./GroupPage";
import { paid } from "./paid";
import { PlanContext } from "./plans";
import type { PlanId } from "./plans";

afterEach(() => {
  cleanup();
  delete paid.pages["members/group"];
});

const on = (plan: PlanId, id = "g-1") =>
  render(createElement(PlanContext.Provider, { value: plan }, createElement(GroupPage, { id })));

const paidPage = () => {
  paid.pages["members/group"] = ({ id }: { id: string }) => createElement("h1", null, `Group ${id}`);
};

test("a paid build's page gets the group's id", () => {
  paidPage();
  on("Team", "0192-a b");
  expect(screen.getByRole("heading", { name: "Group 0192-a b" })).toBeTruthy();
});

test("on a plan without groups the page is locked under its trail", () => {
  paidPage();
  on("Free");
  expect(screen.queryByRole("heading", { name: /^Group g-1/ })).toBeNull();
  expect(screen.getByRole("link", { name: "Groups" }).getAttribute("href")).toBe("#/members/groups");
  expect(screen.getByText("Group")).toBeTruthy();
});

test("a build without the paid page shows the lock, not an empty page", () => {
  on("Team");
  expect(screen.getByRole("link", { name: "User Management" })).toBeTruthy();
  expect(document.querySelector("section")?.textContent).not.toBe("");
});
