import { expect, test } from "@playwright/test";
import {
  acceptInvite,
  consoleHome,
  freshPage,
  invite,
  newProject,
  open,
  saveSecret,
  shareSaved,
  signUpHere,
} from "../../fixtures/selfhost";

// A new self-hosted install, start to finish: the setup link makes the owner, who saves a secret and invites a
// user; the invited user gets in through the link, and someone uninvited does not. There is no mail server: the
// links prove the email.

const stamp = Date.now().toString(36);
const OWNER = `owner-${stamp}@example.test`;
const MEMBER = `member-${stamp}@example.test`;
const STRANGER = `stranger-${stamp}@example.test`;

test("a new install: the setup link makes the owner, invites let users in, nobody else gets in", async ({
  page,
  browser,
}) => {
  const setup = process.env.SETUP_LINK;
  expect(setup, "SETUP_LINK: the link the server printed in its logs").toMatch(/\/#\/setup\/[\w-]+$/);

  // The owner opens the setup link, which says what it is for and offers only the sign-in this install has, creates
  // an account and lands in the install's workspace.
  await page.goto(setup!);
  await expect(page.getByRole("heading", { name: "Set up Locksmith" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Continue with GitHub" })).toHaveCount(0);
  await signUpHere(page, OWNER, stamp);
  await expect(consoleHome(page)).toBeVisible();
  await expect(page.getByRole("banner", { name: "Workspace" })).toContainText("Locksmith");

  // A secret is sealed in the browser and saved (localhost is a secure origin).
  const project = `vault-${stamp}`;
  await newProject(page, project, "prod");
  const key = `API_KEY_${stamp.toUpperCase()}`;
  await saveSecret(page, project, "prod", key, `canary-${stamp}`);

  // Sharing it by link works on a default install: the server reaches the gateway inside the compose network.
  const shared = await shareSaved(page, project, key, `e2e share ${stamp}`);
  const recipient = await freshPage(browser);
  await recipient.goto(shared);
  await recipient.getByRole("button", { name: "Reveal secret" }).click();
  await expect(recipient.getByRole("heading", { name: `e2e share ${stamp}` })).toBeVisible();

  // The owner invites a user and copies the link; the invited user opens it, creates an account and lands in the
  // same workspace.
  const link = await invite(page, MEMBER);

  // The console refuses a second invite to the same address, or one to a user already in, before asking the API (the
  // API's own 409 is covered by services/control-plane/tests/members.rs).
  for (const again of [MEMBER, OWNER]) {
    await page.getByRole("button", { name: "Invite user" }).click();
    await page.getByPlaceholder("name@acme.example").fill(again);
    await page.getByRole("button", { name: "Send invite" }).click();
    await expect(page.getByText(/already has an open invite|already a user of this workspace/).first()).toBeVisible();
    await page.getByRole("form", { name: "Invite user" }).getByRole("button", { name: "Cancel" }).click();
  }

  // An invite opened with another account says so and offers to sign out.
  const other = await invite(page, `other-${stamp}@example.test`);
  const wrong = await freshPage(browser);
  await wrong.goto(other);
  await expect(wrong.getByRole("heading", { name: "Join a Locksmith workspace" })).toBeVisible();
  await signUpHere(wrong, `wrong-${stamp}@example.test`, stamp);
  await expect(wrong.getByRole("heading", { name: "This invite is not for this account" })).toBeVisible();
  await expect(wrong.getByRole("button", { name: "Sign out and use another account" })).toBeVisible();

  // The invited user joins, sees their own role and cannot invite or change roles.
  const member = await acceptInvite(browser, link, MEMBER, stamp);
  await open(member, "#/members");
  const own = member.getByRole("row", { name: new RegExp(MEMBER) });
  await expect(own.getByRole("cell", { name: "Member", exact: true })).toBeVisible();
  await expect(member.getByRole("button", { name: "Invite user" })).toHaveCount(0);
  await expect(member.getByRole("combobox", { name: /^Role of / })).toHaveCount(0);

  // Someone with no invite creates an account and is told to ask for one.
  const stranger = await freshPage(browser);
  await stranger.goto("/");
  await signUpHere(stranger, STRANGER, stamp);
  await expect(stranger.getByText(/invited users only/)).toBeVisible();
  await expect(consoleHome(stranger)).toHaveCount(0);

  // The setup link is spent.
  const late = await freshPage(browser);
  await late.goto(setup!);
  await signUpHere(late, `late-${stamp}@example.test`, stamp);
  await expect(late.getByText(/setup link does not work any more/)).toBeVisible();
});
