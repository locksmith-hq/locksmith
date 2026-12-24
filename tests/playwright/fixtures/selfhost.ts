// The self-hosted bundle (infra/docker/compose.yaml): sign-up and sign-in on its Keycloak, and the console steps the
// install and upgrade tests share. There is no mail server: setup and invite links prove the email.
import { addAddress } from "./invite";
import { expect, type Browser, type Locator, type Page } from "@playwright/test";

/** The password every account made by these tests gets. Dev-only, not a secret. */
export const PASSWORD = "selfhost-e2e-only-1";

/** The console's home link: there once the user is in a workspace. */
export const consoleHome = (page: Page) => page.getByRole("link", { name: "Locksmith home" });

/** From the console's sign-in page (or a setup or invite link): create an account and come back signed in. */
export async function signUpHere(page: Page, email: string, lastName = "Test") {
  await page.getByRole("button", { name: "Continue with email" }).click();
  await page.getByRole("link", { name: "Create an account" }).click();
  await page.locator("#email").fill(email);
  await page.locator("#firstName").fill("Test");
  await page.locator("#lastName").fill(lastName);
  await page.locator("#password").fill(PASSWORD);
  await page.locator("#password-confirm").fill(PASSWORD);
  await page.locator("#kc-register").click();
}

/** From the console's sign-in page: sign in with an account made by `signUpHere`, and wait for the console. */
export async function signInHere(page: Page, email: string) {
  await page.getByRole("button", { name: "Continue with email" }).click();
  await page.locator("#username").fill(email);
  await page.locator("#password").fill(PASSWORD);
  await page.locator("#kc-login").click();
  await expect(consoleHome(page)).toBeVisible();
}

/** A page in a new browser context: no session, as another person's browser. */
export async function freshPage(browser: Browser): Promise<Page> {
  return (await browser.newContext()).newPage();
}

/** Opens a console page by its address, as a link would. */
export async function open(page: Page, hash: string) {
  await page.evaluate((h) => (location.hash = h), hash);
}

/** Creates a project with one environment. */
export async function newProject(page: Page, project: string, env: string) {
  await open(page, "#/projects");
  await page.getByRole("button", { name: "New project" }).first().click();
  const dialog = page.getByRole("dialog", { name: "New project" });
  await dialog.getByLabel("Name", { exact: true }).fill(project);
  await dialog.getByRole("button", { name: "Create project" }).click();
  await expect(page.getByText(`Created ${project}`, { exact: true })).toBeVisible();
  await open(page, `#/projects/${project}/settings`);
  await page.getByLabel("New environment name").fill(env);
  await page.getByRole("button", { name: "Add environment" }).click();
  await expect(page.getByText(env, { exact: true }).first()).toBeVisible();
}

/** Saves a secret, sealed in the browser (localhost is a secure origin). */
export async function saveSecret(page: Page, project: string, env: string, name: string, value: string) {
  await open(page, `#/secrets/${project}/secrets/${env}`);
  await page.getByRole("button", { name: "Add secret" }).click();
  // A dialog now, a form on the page in the release the upgrade test starts from: the form has the same name in both.
  await page.getByRole("form", { name: "Add secret" }).getByRole("textbox", { name: /^Name/ }).fill(name);
  // A text area now, an input in the release the upgrade test starts from.
  await page.locator('[name="value"]').fill(value);
  const stored = page.waitForResponse((r) => r.url().endsWith("/sealed-versions"));
  await page.getByRole("button", { name: "Save secret" }).click();
  expect((await stored).status()).toBe(201);
  await expect(page.getByText(`Saved ${name}`)).toBeVisible();
}

/** Invites `email` from the Members page and returns the invite link. */
export async function invite(page: Page, email: string): Promise<string> {
  await open(page, "#/members");
  const bulk = page.getByRole("button", { name: "Invite users", exact: true });
  const single = page.getByRole("button", { name: "Invite user", exact: true });
  await expect(bulk.or(single)).toBeVisible();
  // The upgrade test's before spec runs on the previous release, whose console (v0.1.1 and older) invites one
  // address at a time from an inline form.
  if (await single.isVisible()) return inviteOne(page, email, single);
  await bulk.click();
  const dialog = page.getByRole("dialog", { name: "Invite users" });
  await addAddress(dialog, email);
  await dialog.getByRole("button", { name: "Send invite" }).click();
  const sent = page.getByRole("dialog", { name: "Invites sent" });
  const link = (await sent.locator("code", { hasText: "#/invite/" }).innerText()).trim();
  expect(link).toMatch(/\/#\/invite\/[\w-]+$/);
  // Closed, so the next invite's link is the only one on the page.
  await sent.getByRole("button", { name: "Done" }).click();
  return link;
}

/** The single-address invite of v0.1.1 and older: a form on the Members page, then the link shown once. */
async function inviteOne(page: Page, email: string, button: Locator): Promise<string> {
  await button.click();
  await page.getByPlaceholder("name@acme.example").fill(email);
  await page.getByRole("button", { name: "Send invite" }).click();
  const link = (await page.locator("code", { hasText: "#/invite/" }).innerText()).trim();
  expect(link).toMatch(/\/#\/invite\/[\w-]+$/);
  await page.getByRole("button", { name: "I have copied it" }).click();
  return link;
}

/** Opens an invite link in a new browser, creates the account and checks it lands in the install's workspace. */
export async function acceptInvite(browser: Browser, link: string, email: string, lastName?: string): Promise<Page> {
  const member = await freshPage(browser);
  await member.goto(link);
  // The link's page names the invited address and hands it to the sign-up page, which fills it in.
  await expect(member.getByText(email, { exact: true })).toBeVisible();
  await member.getByRole("button", { name: "Create an account" }).click();
  await expect(member.locator("#email")).toHaveValue(email);
  await member.locator("#firstName").fill("Test");
  await member.locator("#lastName").fill(lastName ?? "Test");
  await member.locator("#password").fill(PASSWORD);
  await member.locator("#password-confirm").fill(PASSWORD);
  await member.locator("#kc-register").click();
  await expect(consoleHome(member)).toBeVisible();
  await expect(member.getByRole("banner", { name: "Workspace" })).toContainText("Locksmith");
  return member;
}

/** Shares a saved secret by link from its project's Secret sharing page and returns the link. */
export async function shareSaved(page: Page, project: string, name: string, label: string): Promise<string> {
  await open(page, `#/secrets/${project}/sharing`);
  await page.getByRole("button", { name: "Share a secret" }).first().click();
  const sheet = page.getByRole("form", { name: "Share a secret" });
  await sheet.getByRole("radio", { name: "Saved secret" }).click();
  await sheet.getByLabel("Name", { exact: true }).fill(label);
  await sheet.getByRole("button", { name: "Next" }).click();
  const confirm = sheet.getByLabel(`Type ${name} to confirm`);
  if (await confirm.isVisible()) await confirm.fill(name);
  await sheet.getByRole("button", { name: "Create link" }).click();
  const link = await page.getByRole("textbox", { name: "Share link" }).inputValue();
  expect(link).toMatch(/\/#\/s\/[A-Za-z0-9_-]{43}$/);
  return link;
}
