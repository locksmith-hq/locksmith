import { expect, test, type Browser, type Page } from "@playwright/test";

// A new self-hosted install, start to finish: the setup link makes the owner, who saves a secret and invites a
// user; the invited user gets in through the link, and someone uninvited does not. There is no mail server: the
// links prove the email.

const stamp = Date.now().toString(36);
const PASSWORD = "selfhost-e2e-only-1";
const OWNER = `owner-${stamp}@example.test`;
const MEMBER = `member-${stamp}@example.test`;
const STRANGER = `stranger-${stamp}@example.test`;

const consoleHome = (page: Page) => page.getByRole("link", { name: "Locksmith home" });

/** From the console's sign-in page: create an account on the sign-in service, and come back signed in. */
async function signUpHere(page: Page, email: string) {
  await page.getByRole("button", { name: "Continue with email" }).click();
  await page.getByRole("link", { name: "Create an account" }).click();
  await page.locator("#email").fill(email);
  await page.locator("#firstName").fill("Test");
  await page.locator("#lastName").fill(stamp);
  await page.locator("#password").fill(PASSWORD);
  await page.locator("#password-confirm").fill(PASSWORD);
  await page.locator("#kc-register").click();
}

async function freshPage(browser: Browser): Promise<Page> {
  return (await browser.newContext()).newPage();
}

test("a new install: the setup link makes the owner, invites let users in, nobody else gets in", async ({
  page,
  browser,
}) => {
  const setup = process.env.SETUP_LINK;
  expect(setup, "SETUP_LINK: the link the server printed in its logs").toMatch(/\/#\/setup\/[\w-]+$/);

  // The owner opens the setup link, creates an account and lands in the install's workspace.
  await page.goto(setup!);
  await signUpHere(page, OWNER);
  await expect(consoleHome(page)).toBeVisible();
  await expect(page.getByRole("banner", { name: "Workspace" })).toContainText("Locksmith");

  // A secret is sealed in the browser and saved (localhost is a secure origin).
  const project = `vault-${stamp}`;
  const name = `API_KEY_${stamp.toUpperCase()}`;
  await page.evaluate(() => (location.hash = "#/projects"));
  await page.getByRole("button", { name: "New project" }).first().click();
  const newProject = page.getByRole("dialog", { name: "New project" });
  await newProject.getByLabel("Name", { exact: true }).fill(project);
  await newProject.getByRole("button", { name: "Create project" }).click();
  await expect(page.getByText(`Created ${project}`, { exact: true })).toBeVisible();
  await page.evaluate((p) => (location.hash = `#/projects/${p}/settings`), project);
  await page.getByLabel("New environment name").fill("prod");
  await page.getByRole("button", { name: "Add environment" }).click();
  await expect(page.getByText("prod", { exact: true }).first()).toBeVisible();
  await page.evaluate((p) => (location.hash = `#/secrets/${p}/secrets/prod`), project);
  await page.getByRole("button", { name: "Add secret" }).click();
  await page.locator('input[name="name"]').fill(name);
  await page.locator('input[name="value"]').fill(`canary-${stamp}`);
  const stored = page.waitForResponse((r) => r.url().endsWith("/sealed-versions"));
  await page.getByRole("button", { name: "Save secret" }).click();
  expect((await stored).status()).toBe(201);
  await expect(page.getByText(`Saved ${name}`)).toBeVisible();

  // The owner invites a user and copies the link.
  await page.evaluate(() => (location.hash = "#/members"));
  await page.getByRole("button", { name: "Invite user" }).click();
  await page.getByPlaceholder("name@acme.example").fill(MEMBER);
  await page.getByRole("button", { name: "Send invite" }).click();
  const link = (await page.locator("code", { hasText: "#/invite/" }).innerText()).trim();
  expect(link).toMatch(/\/#\/invite\/[\w-]+$/);

  // The invited user opens it, creates an account and lands in the same workspace.
  const member = await freshPage(browser);
  await member.goto(link);
  await signUpHere(member, MEMBER);
  await expect(consoleHome(member)).toBeVisible();
  await expect(member.getByRole("banner", { name: "Workspace" })).toContainText("Locksmith");

  // Someone with no invite creates an account and is told to ask for one.
  const stranger = await freshPage(browser);
  await stranger.goto("/");
  await signUpHere(stranger, STRANGER);
  await expect(stranger.getByText(/invited users only/)).toBeVisible();
  await expect(consoleHome(stranger)).toHaveCount(0);

  // The setup link is spent.
  const late = await freshPage(browser);
  await late.goto(setup!);
  await signUpHere(late, `late-${stamp}@example.test`);
  await expect(late.getByText(/setup link does not work any more/)).toBeVisible();
});
