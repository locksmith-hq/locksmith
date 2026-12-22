// Signing in to the deployed dev environment, whose sign-in pages are the cloud provider's (Cognito managed login: the
// address, then the password). Its one user is a test account of its own, given from outside.
import type { Page } from "@playwright/test";
import { home } from "./console";
import { expect } from "@playwright/test";

/** The account from E2E_DEV_EMAIL and E2E_DEV_PASSWORD. The password is never printed. */
export function hostedAccount(): { email: string; password: string } {
  const { E2E_DEV_EMAIL: email, E2E_DEV_PASSWORD: password } = process.env;
  if (!email || !password) throw new Error("E2E_DEV_EMAIL and E2E_DEV_PASSWORD are not set: the dev test account");
  return { email, password };
}

/** Signs in from the console's address, past the waiting-list page when there is one. */
export async function hostedSignIn(page: Page, { email, password }: { email: string; password: string }) {
  await page.goto("/");
  const withEmail = page.getByRole("button", { name: "Continue with email" });
  const gate = page.getByRole("button", { name: "Sign in", exact: true });
  await expect(withEmail.or(gate).first()).toBeVisible({ timeout: 30_000 });
  if (!(await withEmail.isVisible())) await gate.click();
  await withEmail.click();
  const secret = page.locator('input[name="password"]:visible');
  await page.locator('input[name="username"]:visible').fill(email);
  if (!(await secret.isVisible())) await page.locator('button[type="submit"]:visible').first().click();
  // Not `fill`'s own error on a failure: it would print the value it typed.
  await secret.waitFor();
  await secret.fill(password).catch(() => {
    throw new Error("the password could not be typed");
  });
  await page.locator('button[type="submit"]:visible').first().click();
  await expect(home(page), "the console opens after the sign-in").toBeVisible({ timeout: 30_000 });
}
