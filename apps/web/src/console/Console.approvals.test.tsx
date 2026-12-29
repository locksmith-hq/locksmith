import { screen, within } from "@testing-library/react";
import { beforeEach, expect, test } from "vitest";
import { goTo, openConsole, page } from "./test-console";

beforeEach(() => localStorage.clear());

test("Approvals is in the sidebar for everyone, and lists requests for access", async () => {
  await openConsole("#/home");
  expect(
    within(screen.getByRole("navigation", { name: "Console" })).getByRole("link", { name: "Approvals" }),
  ).toHaveAttribute("href", "#/approvals");
  await goTo("#/approvals");
  expect(await page().findByText("Dana Cohen")).toBeVisible();
  expect(page().getByRole("heading", { level: 1, name: "Approvals" })).toBeVisible();
});

test("the address of a secret's row opens the form, and closing it leaves the page's own address", async () => {
  const { user } = await openConsole("#/approvals/ask");
  const form = await screen.findByRole("form", { name: "Ask for access" });
  await user.click(within(form).getByRole("button", { name: "Cancel" }));
  expect(screen.queryByRole("form", { name: "Ask for access" })).toBeNull();
  expect(location.hash).toBe("#/approvals");
});
