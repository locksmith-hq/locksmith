import { createHash, randomBytes } from "node:crypto";
import { addAddress } from "../../fixtures/invite";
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
    await page.getByRole("button", { name: "Invite users" }).click();
    const dialog = page.getByRole("dialog", { name: "Invite users" });
    await addAddress(dialog, again);
    await expect(dialog.getByText(/already has an open invite|already a user of this workspace/).first()).toBeVisible();
    await expect(dialog.getByRole("button", { name: "Send invite" })).toBeDisabled();
    await dialog.getByRole("button", { name: "Cancel" }).click();
  }

  // An invite opened with another account says so and offers to sign out.
  const other = await invite(page, `other-${stamp}@example.test`);
  const wrong = await freshPage(browser);
  await wrong.goto(other);
  await expect(wrong.getByRole("heading", { name: /^Join / })).toBeVisible();
  await signUpHere(wrong, `wrong-${stamp}@example.test`, stamp);
  await expect(wrong.getByRole("heading", { name: "This invite is not for this account" })).toBeVisible();
  await expect(wrong.getByRole("button", { name: "Sign out and use another account" })).toBeVisible();

  // The invited user joins, sees their own role and cannot invite or change roles.
  const member = await acceptInvite(browser, link, MEMBER, stamp);
  await open(member, "#/members");
  const own = member.getByRole("row", { name: new RegExp(MEMBER) });
  await expect(own.getByRole("cell", { name: "Member", exact: true })).toBeVisible();
  await expect(member.getByRole("button", { name: "Invite users" })).toHaveCount(0);
  await expect(member.getByRole("combobox", { name: /^Role of / })).toHaveCount(0);

  // Nor through the API: a request without the workspace header acts in the install's workspace, where a member may
  // not invite (an older release put it in the member's hidden personal workspace, which let outsiders in).
  const sent = member.waitForRequest((r) => r.url().includes("/v1/") && !!r.headers()["authorization"]);
  await member.reload();
  const seen = await sent;
  const api = seen.url().slice(0, seen.url().indexOf("/v1/"));
  const authorization = seen.headers()["authorization"] ?? "";
  const outsider = await member.request.post(`${api}/v1/orgs/current/invites`, {
    headers: { authorization },
    data: { email: `outsider-${stamp}@example.test`, role: "owner" },
  });
  expect(outsider.status()).toBe(403);
  const listed = await member.request.get(`${api}/v1/orgs`, { headers: { authorization } });
  expect(((await listed.json()) as { items: unknown[] }).items).toHaveLength(1);

  await expect(consoleHome(member)).toBeVisible(); // the reload signs in again through Keycloak: let it finish

  // A member does not get to take the production tag off (only the owner, admins and the project's admins do).
  await open(member, `#/projects/${project}/settings`);
  await member.getByRole("button", { name: "Actions for production" }).click();
  await expect(member.getByRole("menuitem", { name: "Open secrets" })).toBeVisible();
  await expect(member.getByRole("menuitem", { name: "Remove production tag" })).toHaveCount(0);
  await member.keyboard.press("Escape");

  // A user who forgot their password: with no mail server, "Forgot your password?" on the sign-in page says to ask an
  // owner or admin, and the owner makes a reset link on the user's page.
  const forgot = await freshPage(browser);
  await forgot.goto("/");
  await forgot.getByRole("button", { name: "Continue with email" }).click();
  await forgot.getByRole("link", { name: "Forgot your password?" }).click();
  await expect(forgot.getByRole("heading", { name: "Reset your password" })).toBeVisible();
  await forgot.getByLabel("Email").fill(MEMBER);
  await forgot.getByRole("button", { name: "Send reset link" }).click();
  await expect(forgot.getByText(/Ask a workspace owner or admin for a password reset link/)).toBeVisible();

  // The owner's page loaded the users while the invite was still open: reload so the member shows as joined.
  await page.reload();
  await expect(consoleHome(page)).toBeVisible();
  await open(page, `#/members/user/${encodeURIComponent(MEMBER)}`);
  const reset = page.getByRole("group", { name: "Password reset" });
  await reset.getByRole("button", { name: "Make a reset link" }).click();
  await page.getByRole("button", { name: "Make link" }).click();
  const resetLink = (await reset.getByLabel("Reset link", { exact: true }).textContent()) ?? "";
  expect(resetLink).toMatch(/\/#\/reset\/[A-Za-z0-9_-]{43}$/);
  const NEW_PASSWORD = `new-password-${stamp}`;
  const chooser = await freshPage(browser);
  await chooser.goto(resetLink);
  await chooser.getByLabel(/^New password\W*$/).fill(NEW_PASSWORD);
  await chooser.getByLabel("New password again").fill(NEW_PASSWORD);
  await chooser.getByRole("button", { name: "Change password" }).click();
  await expect(chooser.getByRole("heading", { name: "Password changed" })).toBeVisible();
  // The new password signs in; the link is spent.
  await chooser.getByRole("link", { name: "Sign in" }).click();
  await chooser.getByRole("button", { name: "Continue with email" }).click();
  await chooser.locator("#username").fill(MEMBER);
  await chooser.locator("#password").fill(NEW_PASSWORD);
  await chooser.locator("#kc-login").click();
  await expect(consoleHome(chooser)).toBeVisible();
  const spent = await freshPage(browser);
  await spent.goto(resetLink);
  await spent.getByLabel(/^New password\W*$/).fill(NEW_PASSWORD);
  await spent.getByLabel("New password again").fill(NEW_PASSWORD);
  await spent.getByRole("button", { name: "Change password" }).click();
  await expect(spent.getByText(/expired or was already used/)).toBeVisible();

  // Someone with no invite creates an account and is told to ask for one.
  const stranger = await freshPage(browser);
  await stranger.goto("/");
  await signUpHere(stranger, STRANGER, stamp);
  await expect(stranger.getByText(/invited users only/)).toBeVisible();
  await expect(consoleHome(stranger)).toHaveCount(0);

  // `smith login --user` in the owner's browser: they grant the access, and the last page says they are done.
  const { oidcIssuer } = (await (await page.request.get("/config.json")).json()) as { oidcIssuer: string };
  const device = await page.request.post(`${oidcIssuer}/protocol/openid-connect/auth/device`, {
    form: {
      client_id: "smith-cli",
      scope: "openid",
      code_challenge: createHash("sha256").update(randomBytes(32).toString("hex")).digest("base64url"),
      code_challenge_method: "S256",
    },
  });
  await page.goto(((await device.json()) as { verification_uri_complete: string }).verification_uri_complete);
  await page.getByRole("button", { name: "Yes" }).click();
  await expect(page.getByText("You may close this browser window")).toBeVisible();

  // The setup link is spent.
  const late = await freshPage(browser);
  await late.goto(setup!);
  await signUpHere(late, `late-${stamp}@example.test`, stamp);
  await expect(late.getByText(/setup link does not work any more/)).toBeVisible();
});
