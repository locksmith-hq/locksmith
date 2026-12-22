// What the review specs share: a signed-in owner whose workspace has something on every page.
import { mergeTests, type Browser, type BrowserContextOptions, type Page } from "@playwright/test";
import { randomBytes } from "node:crypto";
import { test as agentTest } from "../../fixtures/agents";
import { freshUser, signIn, test as consoleTest } from "../../fixtures/console";
import { Workspace } from "../../fixtures/workspace";
import { DEV } from "../../stacks";

/** The agents' fixtures (gateways, upstream mocks) and the console's guard in one `test`. */
export const test = mergeTests(consoleTest, agentTest);
export { expect } from "@playwright/test";

/** A value like a real key's, never printed. */
export const value = () => `e2e-${randomBytes(16).toString("hex")}`;

/** Signs in a new user on `page`; returns their email and their workspace's id. */
export async function owner(page: Page): Promise<{ email: string; password: string; org: string }> {
  const user = await freshUser("review");
  const orgs = page.waitForResponse((r) => new URL(r.url()).pathname === "/v1/orgs" && r.status() === 200);
  await signIn(page, user);
  const body = (await (await orgs).json()) as { items?: { id: string }[] } | { id: string }[];
  const org = (Array.isArray(body) ? body : (body.items ?? []))[0]?.id;
  if (!org) throw new Error("the new user has no workspace");
  return { ...user, org };
}

/** Fills the workspace through the API: a project `app` with secrets, a binding and an agent with a grant. */
export async function fill(browser: Browser, org: string, origin = "https://api.example.com") {
  const context = await browser.newContext({ baseURL: DEV.api });
  const w = await Workspace.create(context.request, org);
  const [stripe] = await Promise.all([w.secret("STRIPE_API_KEY", value()), w.secret("DATABASE_URL", value())]);
  await w.httpBinding(stripe, origin);
  await w.agent(stripe);
  await context.close();
}

/** The screens the walk uses. */
export const SCREENS: Record<string, BrowserContextOptions> = {
  light: { viewport: { width: 1440, height: 900 } },
  dark: { viewport: { width: 1440, height: 900 }, colorScheme: "dark" },
  phone: { viewport: { width: 390, height: 844 }, isMobile: true, hasTouch: true },
};
