// The web console on the dev stack: sign-in through Keycloak, navigation, and the guard every console test runs.
import { expect, test as base, type Page } from "@playwright/test";
import { createUser } from "./keycloak";
import { mailedLink } from "./mail";
import { USERS, type User } from "./users";
import { TARGET } from "../stacks/target";

/** Names what a run creates, so the suite can run again on the same database. */
export const stamp = Date.now().toString(36);

/** One of the known users, or one a test made for itself. */
type Who = User | { email: string; password: string };

/** A new verified user of this run, for a test that changes how its user signs in. */
export async function freshUser(label: string): Promise<{ email: string; password: string }> {
  const email = `${label}-${stamp}-${Math.random().toString(36).slice(2, 8)}@locksmith.test`;
  const password = "fresh-dev-only";
  await createUser(email, password, label);
  return { email, password };
}

const console_ = (page: Page) => page.getByRole("link", { name: "Locksmith home" });

/**
 * Fills in Keycloak's own page, as a user would, from wherever the page is (the sign-in page, or a link such as an
 * invite), and waits to be back on the console's address. A user whose address is not verified yet follows the
 * emailed link. Returns when the sign-in started (ms), for reading the emails it sent.
 */
export async function keycloakSignIn(page: Page, who: Who): Promise<number> {
  const { email, password } = typeof who === "string" ? USERS[who] : who;
  const after = Date.now() - 1000;
  await page.getByRole("button", { name: "Continue with email" }).click();
  await page.locator("#username").fill(email);
  await page.locator("#password").fill(password);
  await page.locator("#kc-login").click();
  await page.waitForURL((u) => u.origin === new URL(TARGET.console).origin || u.search.includes("VERIFY_EMAIL"));
  if (page.url().includes("VERIFY_EMAIL")) await page.goto(await mailedLink(email, after));
  return after;
}

/** The page that asks for the emailed sign-in code before the console opens. */
export const codePage = (page: Page) => page.getByRole("heading", { level: 1, name: "Check your email" });

/** Signs in through Keycloak and waits for the console. */
export async function signInHere(page: Page, who: Who) {
  await keycloakSignIn(page, who);
  await expect(console_(page)).toBeVisible();
}

/** Signs in on a fresh page. */
export async function signIn(page: Page, who: Who = "alice") {
  await page.goto("/");
  await signInHere(page, who);
}

/**
 * Reloads the page. Tokens live in memory only, so the console goes back through Keycloak by itself; Keycloak's own
 * session signs the user in again without a password or a click.
 */
export async function reload(page: Page) {
  await page.reload();
  await signInAgain(page);
}

/** After the console reloaded itself (it does when it opens another organization): back in, no password, no click. */
export async function signInAgain(page: Page) {
  await expect(console_(page)).toBeVisible();
  await expect(page.locator("#password")).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Continue with email" })).toHaveCount(0);
}

/** Signs out from User settings and waits for the sign-in page. */
export async function signOut(page: Page) {
  await open(page, "#/account");
  await page.getByRole("button", { name: "Sign out", exact: true }).click();
  await expect(page.getByRole("button", { name: "Continue with email" })).toBeVisible();
}

/** Opens a console page by its address, as a link would. */
export async function open(page: Page, hash: string) {
  await page.evaluate((h) => (location.hash = h), hash);
}

/** Makes a project from the Projects page. The console then opens it. */
export async function newProject(page: Page, name: string) {
  await open(page, "#/projects");
  await page.getByRole("button", { name: "New project" }).first().click();
  const dialog = page.getByRole("dialog", { name: "New project" });
  await dialog.getByLabel("Name", { exact: true }).fill(name);
  await dialog.getByRole("button", { name: "Create project" }).click();
  await expect(page.getByText(`Created ${name}`, { exact: true })).toBeVisible();
}

/** Makes an agent identity with no access from the Agents page, and stops where its access key is shown, once. */
export async function newAgent(page: Page, name: string) {
  await open(page, "#/access/agents");
  await page.getByRole("button", { name: "New agent" }).first().click();
  const form = page.getByRole("dialog", { name: "New agent" });
  await form.getByLabel("Name", { exact: true }).fill(name);
  await form.getByLabel("Purpose").fill("End-to-end test");
  await form.getByRole("button", { name: "Next" }).click();
  await form.getByRole("button", { name: "Skip" }).click(); // no project: workspace-wide
  await form.getByRole("button", { name: "Skip" }).click(); // no access yet
  await form.getByRole("button", { name: "Next" }).click();
  await form.getByRole("button", { name: "Create agent" }).click();
  await expect(page.getByRole("heading", { name: `Connect ${name}` })).toBeVisible();
}

/** Makes a workspace and waits for the console to open it, which signs in again. */
export async function newWorkspace(page: Page, name: string) {
  await open(page, "#/welcome");
  await page.getByLabel("Workspace name").fill(name);
  const created = page.waitForResponse((r) => r.request().method() === "POST" && r.url().endsWith("/v1/orgs"));
  await page.getByRole("button", { name: "Create workspace" }).click();
  expect((await created).status()).toBe(201);
  await signInAgain(page);
  await expect(page.getByRole("banner", { name: "Workspace" })).toContainText(name);
}

/**
 * Every test records the API calls the browser makes and fails if any reaches an internal route or a secret's
 * material, or if the API answers a call with a server error.
 */
export const test = base.extend<{ calls: string[] }>({
  calls: [
    async ({ page }, use) => {
      const calls: string[] = [];
      const failed: string[] = [];
      page.on("response", (r) => {
        const u = new URL(r.url());
        if (!u.pathname.startsWith("/v1/") && !u.pathname.startsWith("/internal/")) return;
        const line = `${r.request().method()} ${u.pathname}`;
        calls.push(`${r.status()} ${line}`);
        if (r.status() >= 500) failed.push(`${r.status()} ${line}`);
      });
      await use(calls);
      expect(calls.filter((c) => c.includes(" /internal/") || c.includes("/material"))).toEqual([]);
      expect(failed).toEqual([]);
    },
    { auto: true },
  ],
});
export { console_ as home, expect, USERS };
