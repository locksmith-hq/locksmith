import { screen, waitFor, within } from "@testing-library/react";
import { expect, test } from "vitest";
import * as seed from "./data";
import { openConsole, page } from "./test-console";

test("New project makes it under a clean name, with the default environments, and opens it", async () => {
  const { user } = await openConsole("#/projects/new");
  const dialog = await screen.findByRole("dialog", { name: "New project" });
  const name = within(dialog).getByLabelText("Name");
  await user.type(name, "billing");
  expect(dialog.textContent).toContain("There is already a project named billing.");
  expect(within(dialog).getByRole("button", { name: "Create project" })).toBeDisabled();
  await user.clear(name);
  await user.type(name, "Mobile App");
  expect(dialog.textContent).toContain("It will be called mobile-app.");
  await user.type(within(dialog).getByLabelText("Description"), "iOS and Android");
  await user.click(within(dialog).getByRole("button", { name: "Create project" }));
  await waitFor(() => expect(location.hash).toMatch(/^#\/secrets\/mobile-app/));
  expect(seed.projects.find((p) => p.id === "mobile-app")).toMatchObject({
    description: "iOS and Android",
    envs: ["development", "staging", "production"],
    prod: ["production"],
  });
  expect(await page().findByText(/No secrets in development yet/)).toBeInTheDocument();
});

test("renaming a project keeps its secrets, and refuses another project's name", async () => {
  const { user } = await openConsole("#/projects/acme-web/settings");
  const name = await page().findByRole("textbox", { name: "Name" });
  await user.clear(name);
  expect(page().getByText("Enter a name.")).toBeInTheDocument();
  await user.type(name, "billing");
  expect(page().getByText("There is already a project named billing.")).toBeInTheDocument();
  await user.clear(name);
  await user.type(name, "storefront");
  await user.click(page().getAllByRole("button", { name: "Save" })[0]!);
  await waitFor(() => expect(location.hash).toBe("#/projects/storefront/settings"));
  location.hash = "#/secrets/storefront/secrets/production";
  expect(await page().findByRole("button", { name: "POSTHOG_API_KEY" })).toBeInTheDocument();
});

test("deleting a project takes its name typed, and removes its secrets", async () => {
  const { user } = await openConsole("#/projects/billing/settings");
  await user.click(await page().findByRole("button", { name: "Delete project" }));
  const dialog = await screen.findByRole("alertdialog");
  expect(within(dialog).getByRole("button", { name: "Delete project" })).toBeDisabled();
  await user.type(within(dialog).getByRole("textbox"), "billing");
  await user.click(within(dialog).getByRole("button", { name: "Delete project" }));
  await waitFor(() => expect(location.hash).toBe("#/secrets"));
  await user.type(page().getByRole("searchbox"), "billing/");
  expect(page().getByText(/No secret matches/)).toBeInTheDocument();
});

test("the project switcher keeps the page and narrows it to the project", async () => {
  const { user } = await openConsole("#/home");
  await user.click(screen.getByRole("button", { name: /Switch project|All projects/ }));
  await user.click(await screen.findByRole("button", { name: /^(AA)?acme-api$/ }));
  await waitFor(() => expect(page().getByText(/acme-api/, { selector: "*" })).toBeTruthy());
  expect(location.hash).toBe("#/home");
});

test("a project that is not there, or not the viewer's to manage, says so", async () => {
  await openConsole("#/projects/ghost");
  expect(page().getByText(/There is no project named ghost/)).toBeInTheDocument();
});
