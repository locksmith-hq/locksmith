import { addAddress } from "../../fixtures/invite";
import {
  expect,
  freshUser,
  newWorkspace,
  open,
  reload,
  signIn,
  signInAgain,
  signInHere,
  stamp,
  test,
  USERS,
} from "../../fixtures/console";
import { mailedCode } from "../../fixtures/mail";

// One organization's whole life: create it, invite a person who accepts, rename it, remove them, delete it.
test("a team organization: create, invite and accept, rename, remove a member, delete", async ({ page, browser }) => {
  const name = `Team ${stamp}`;
  const renamed = `Team ${stamp} renamed`;
  // A user of its own: deleting emails a code, and codes are limited per user.
  const owner = await freshUser("team");
  await signIn(page, owner);

  // The number of workspaces is a console rule the API does not enforce, and the open build has no plan catalog, so a
  // real workspace there is not limited to one: a second workspace needs no upgrade.
  await newWorkspace(page, name);

  const inviteBob = async () => {
    await open(page, "#/members");
    await page.getByRole("button", { name: "Invite users" }).click();
    await addAddress(page.getByRole("dialog", { name: "Invite users" }), USERS.bob.email);
    await page.getByRole("button", { name: "Send invite" }).click();
    const sent = page.getByRole("dialog", { name: "Invites sent" });
    const link = (await sent.locator("code", { hasText: "#/invite/" }).innerText()).trim();
    expect(link).toMatch(/^http:\/\/localhost:5173\/#\/invite\/[\w-]+$/);
    return link;
  };
  const link = await inviteBob();

  // Bob opens the link in his own browser and signs in: he joins and lands in the organization.
  const bob = await browser.newContext();
  const bobPage = await bob.newPage();
  await bobPage.goto(link);
  // The sign-in page says what the invite is for, so signing in from it joins without asking again.
  await expect(bobPage.getByText(USERS.bob.email, { exact: true })).toBeVisible();
  await signInHere(bobPage, "bob");
  await expect(bobPage.getByRole("banner", { name: "Workspace" })).toContainText(name);
  // A member is not offered what only an owner may do.
  await open(bobPage, "#/settings");
  await expect(bobPage.locator("main")).toContainText("Workspace name");
  await expect(bobPage.getByRole("button", { name: /^Delete / })).toHaveCount(0);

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

  // Bob is signed in when he opens a second invite: it asks him first instead of joining at once.
  const again = await inviteBob();
  // In a tab of its own: the first one reloads by itself once it finds out that he was removed.
  const secondTab = await bob.newPage();
  await secondTab.goto(again);
  await expect(secondTab.getByRole("button", { name: `Join ${name}` })).toBeVisible();
  await expect(secondTab.getByRole("button", { name: "Not now" })).toBeVisible();
  await bob.close();
  await reload(page);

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
  const answer = () =>
    page.waitForResponse((r) => r.request().method() === "DELETE" && /\/v1\/orgs\/[^/]+$/.test(r.url()));
  // Deleting needs a fresh code: refused at first, then made again once the emailed code is in.
  const after = Date.now() - 1000;
  const refused = answer();
  await dialog.getByRole("button", { name: `Delete ${renamed}` }).click();
  expect((await refused).status()).toBe(403);
  const code = page.getByRole("dialog", { name: "Check your email" });
  await expect(code).toBeVisible();
  const deleted = answer();
  await code.getByLabel("Code").fill(await mailedCode(owner.email, after));
  expect((await deleted).status()).toBe(204);
  // Deleted, the console goes back to the personal workspace.
  await signInAgain(page);
  await expect(page.getByRole("banner", { name: "Workspace" })).not.toContainText(name);
});
