import { expect, test } from "@playwright/test";
import {
  acceptInvite,
  consoleHome,
  freshPage,
  invite,
  newProject,
  saveSecret,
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

  // The owner opens the setup link, creates an account and lands in the install's workspace.
  await page.goto(setup!);
  await signUpHere(page, OWNER, stamp);
  await expect(consoleHome(page)).toBeVisible();
  await expect(page.getByRole("banner", { name: "Workspace" })).toContainText("Locksmith");

  // A secret is sealed in the browser and saved (localhost is a secure origin).
  const project = `vault-${stamp}`;
  await newProject(page, project, "prod");
  await saveSecret(page, project, "prod", `API_KEY_${stamp.toUpperCase()}`, `canary-${stamp}`);

  // The owner invites a user and copies the link; the invited user opens it, creates an account and lands in the
  // same workspace.
  const link = await invite(page, MEMBER);
  await acceptInvite(browser, link, MEMBER, stamp);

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
