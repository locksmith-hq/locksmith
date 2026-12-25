import { screen, waitFor, within } from "@testing-library/react";
import { expect, test } from "vitest";
import { goTo, openConsole, page, pickAction, rowOf } from "./test-console";

const actionsOf = (user: string) => within(rowOf(user)).getByRole("button", { name: /Actions for/ });

test("the viewer cannot change their own role or remove themselves", async () => {
  await openConsole("#/members");
  const own = within(rowOf("tomer@acme.example"));
  expect(own.queryByRole("combobox")).toBeNull();
  expect(own.queryByRole("button", { name: /Actions for/ })).toBeNull();
});

test("a role picked in the table is kept", async () => {
  const { user } = await openConsole("#/members");
  await user.click(within(rowOf("ravi@")).getByRole("combobox", { name: "Role of Ravi Menon" }));
  await user.click(await screen.findByRole("option", { name: "Admin" }));
  await waitFor(() => expect(within(rowOf("ravi@")).getByRole("combobox")).toHaveTextContent("Admin"));
  // An admin works on every project.
  expect(rowOf("ravi@").textContent).toContain("All projects");
});

test("a user is removed only after a confirmation", async () => {
  const { user } = await openConsole("#/members");
  await pickAction(user, actionsOf("sam@"), "Remove from workspace");
  let ask = await screen.findByRole("alertdialog");
  expect(ask.textContent).toContain("Remove Sam Ito from this workspace?");
  await user.click(within(ask).getByRole("button", { name: "Cancel" }));
  expect(rowOf("sam@")).toBeInTheDocument();
  await pickAction(user, actionsOf("sam@"), "Remove from workspace");
  ask = await screen.findByRole("alertdialog");
  await user.click(within(ask).getByRole("button", { name: "Remove" }));
  await waitFor(() => expect(() => rowOf("sam@")).toThrow());
});

test("blocking a user's agents shows on their row until it is lifted", async () => {
  const { user } = await openConsole("#/members");
  await user.click(actionsOf("dana@"));
  const sub = await screen.findByRole("menuitem", { name: "Block agents" });
  sub.focus();
  await user.keyboard("{ArrowRight}");
  await user.click(await screen.findByRole("menuitem", { name: "For 1 hour" }));
  const ask = await screen.findByRole("alertdialog");
  await user.click(within(ask).getByRole("button", { name: /^Block/ }));
  await waitFor(() => expect(rowOf("dana@").textContent).toContain("Agents blocked"));
  await pickAction(user, actionsOf("dana@"), "Unblock agents");
  await waitFor(() => expect(rowOf("dana@").textContent).not.toContain("Agents blocked"));
});

test("Preview shows the console as that user sees it, and stops", async () => {
  const { user } = await openConsole("#/members");
  await pickAction(user, actionsOf("lea@"), "Preview as Lea");
  expect(await screen.findByText(/Previewing as Lea Fischer/)).toBeInTheDocument();
  await goTo("#/projects");
  // Only the projects Lea is in, and no way to make one.
  expect(page().getByText("billing")).toBeInTheDocument();
  expect(page().queryByText("acme-api")).toBeNull();
  expect(page().queryByRole("button", { name: "New project" })).toBeNull();
  await user.click(screen.getByRole("button", { name: "Stop preview" }));
  expect(await page().findByText("acme-api")).toBeInTheDocument();
});

test("a project admin is not offered an SSH server, which only the workspace's owners and admins can save", async () => {
  const { user } = await openConsole("#/members");
  await pickAction(user, actionsOf("ravi@"), "Preview as Ravi");
  await goTo("#/secrets/acme-api/secrets/development");
  expect(await page().findByRole("button", { name: "Add secret" })).toBeInTheDocument();
  expect(page().queryByRole("button", { name: "Add SSH server" })).toBeNull();
  await user.click(screen.getByRole("button", { name: "Stop preview" }));
  expect(await page().findByRole("button", { name: "Add SSH server" })).toBeInTheDocument();
});

test("a row opens the user's page", async () => {
  const { user } = await openConsole("#/members");
  await user.click(within(rowOf("dana@")).getByText("dana@acme.example"));
  await waitFor(() => expect(location.hash).toMatch(/^#\/members\/user\/dana/));
});
