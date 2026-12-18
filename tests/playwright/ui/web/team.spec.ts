import { addAddress } from "../../fixtures/invite";
import { expect, open, reload, signIn, signInAgain, signInHere, stamp, test, USERS } from "../../fixtures/console";

// One organization's whole life: create it, invite a person who accepts, rename it, remove them, delete it.
test("a team organization: create, invite and accept, rename, remove a member, delete", async ({ page, browser }) => {
  const name = `Team ${stamp}`;
  const renamed = `Team ${stamp} renamed`;
  await signIn(page);

  // The number of workspaces is a console rule the API does not enforce, and the open build has no plan catalog, so a
  // real workspace there is not limited to one: a second workspace needs no upgrade.
  await open(page, "#/welcome");
  await page.getByRole("radio", { name: "Organization" }).click();
  await page.getByLabel("Organization name").fill(name);
  const created = page.waitForResponse((r) => r.request().method() === "POST" && r.url().endsWith("/v1/orgs"));
  await page.getByRole("button", { name: "Create workspace" }).click();
  expect((await created).status()).toBe(201);
  // The console opens the new organization on fresh data, which signs in again.
  await signInAgain(page);
  await expect(page.getByRole("banner", { name: "Workspace" })).toContainText(name);

  await open(page, "#/members");
  await page.getByRole("button", { name: "Invite users" }).click();
  await addAddress(page.getByRole("dialog", { name: "Invite users" }), USERS.bob.email);
  await page.getByRole("button", { name: "Send invite" }).click();
  const link = (
    await page.getByRole("dialog", { name: "Invites sent" }).locator("code", { hasText: "#/invite/" }).innerText()
  ).trim();
  expect(link).toMatch(/^http:\/\/localhost:5173\/#\/invite\/[\w-]+$/);

  // Bob opens the link in his own browser and signs in: he joins and lands in the organization.
  const bob = await browser.newContext();
  const bobPage = await bob.newPage();
  await bobPage.goto(link);
  await signInHere(bobPage, "bob");
  await expect(bobPage.getByRole("banner", { name: "Workspace" })).toContainText(name);
  await bob.close();

  // Alice sees Bob as a member now.
  await reload(page);
  await open(page, "#/members");
  await expect(page.getByText(USERS.bob.email).first()).toBeVisible();
  // The row's actions are named after Bob's display name, which the console now saves from his token, so find his row
  // by email instead.
  const bobRow = page.getByRole("row").filter({ hasText: USERS.bob.email });
  const removed = page.waitForResponse((r) => r.request().method() === "DELETE" && /\/members\//.test(r.url()));
  await bobRow.getByRole("button", { name: /^Actions for / }).click();
  await page.getByRole("menuitem", { name: "Remove from workspace" }).click();
  await page.getByRole("alertdialog").getByRole("button", { name: "Remove", exact: true }).click();
  expect((await removed).status()).toBe(204);
  await expect(bobRow).toHaveCount(0);

  await open(page, "#/settings");
  await page.getByLabel("Name", { exact: true }).fill(renamed);
  await page.getByRole("button", { name: "Save" }).click();
  await expect(page.getByText("Settings saved")).toBeVisible();
  await reload(page);
  await expect(page.getByRole("banner", { name: "Workspace" })).toContainText(renamed);

  await open(page, "#/settings");
  await page.getByRole("button", { name: `Delete ${renamed}` }).click();
  const dialog = page.getByRole("alertdialog");
  await dialog.getByLabel(/to confirm/).fill(renamed);
  const deleted = page.waitForResponse((r) => r.request().method() === "DELETE" && /\/v1\/orgs\/[^/]+$/.test(r.url()));
  await dialog.getByRole("button", { name: `Delete ${renamed}` }).click();
  expect((await deleted).status()).toBe(204);
  // Deleted, the console goes back to the personal workspace.
  await signInAgain(page);
  await expect(page.getByRole("banner", { name: "Workspace" })).toContainText("Personal");
});
