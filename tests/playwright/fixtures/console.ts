// The web console on the dev stack: sign-in through Keycloak, navigation, and the guard every console test runs.
import { expect, test as base, type Page } from "@playwright/test";
import { mailedLink } from "./mail";
import { USERS, type User } from "./users";
import { DEV } from "../stacks";

/** Names what a run creates, so the suite can run again on the same database. */
export const stamp = Date.now().toString(36);

const console_ = (page: Page) => page.getByRole("link", { name: "Locksmith home" });

/**
 * Signs in through Keycloak's own page, as a user would, from wherever the page is (the sign-in page, or a link
 * such as an invite), and waits for the console. A user whose address is not verified yet follows the emailed link.
 */
export async function signInHere(page: Page, who: User) {
  const after = Date.now() - 1000;
  await page.getByRole("button", { name: "Continue with email" }).click();
  await page.locator("#username").fill(USERS[who].email);
  await page.locator("#password").fill(USERS[who].password);
  await page.locator("#kc-login").click();
  await page.waitForURL((u) => u.origin === new URL(DEV.console).origin || u.search.includes("VERIFY_EMAIL"));
  if (page.url().includes("VERIFY_EMAIL")) await page.goto(await mailedLink(USERS[who].email, after));
  await expect(console_(page)).toBeVisible();
}

/** Signs in on a fresh page. */
export async function signIn(page: Page, who: User = "alice") {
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

/** Opens a console page by its address, as a link would. */
export async function open(page: Page, hash: string) {
  await page.evaluate((h) => (location.hash = h), hash);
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
export { expect, USERS };
