import { screen, within } from "@testing-library/react";
import { beforeEach, expect, test } from "vitest";
import { members } from "./data";
import { goTo, openConsole, page, pickAction, rowOf } from "./test-console";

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

test("closing the form leaves the page's own address", async () => {
  const { user } = await openConsole("#/approvals/ask");
  const form = await screen.findByRole("form", { name: "Ask for access" });
  await user.click(within(form).getByRole("button", { name: "Cancel" }));
  expect(screen.queryByRole("form", { name: "Ask for access" })).toBeNull();
  expect(location.hash).toBe("#/approvals");
});

const secretMenu = () => within(rowOf("DATABASE_URL")).getByRole("button", { name: /Actions/ });

test("a secret's row asks for that secret, for a user who does not manage the project", async () => {
  // The viewer is the first of the sample's users: here a developer of the project.
  const sam = members.findIndex((m) => m.name === "Sam Ito");
  const was = [...members];
  members.unshift(...members.splice(sam, 1));
  try {
    const { user } = await openConsole("#/secrets/acme-api/secrets/production");
    await pickAction(user, secretMenu(), "Ask for access");
    const form = await screen.findByRole("form", { name: "Ask for access" });
    expect(location.hash).toMatch(/^#\/approvals\/ask\/.+/);
    expect(within(form).getByText("1 secret chosen.")).toBeVisible();
    expect(within(form).getByRole("checkbox", { name: "DATABASE_URL" })).toBeChecked();
  } finally {
    members.splice(0, members.length, ...was);
  }
});

test("whoever manages the project has the secret already, so its row does not ask", async () => {
  const { user } = await openConsole("#/secrets/acme-api/secrets/production");
  await user.click(secretMenu());
  expect(await screen.findByRole("menuitem", { name: "Give access" })).toBeVisible();
  expect(screen.queryByRole("menuitem", { name: "Ask for access" })).toBeNull();
});
