// What the review specs share: a signed-in owner whose workspace has something on every page. Everything is done as that
// owner, through the sign-in and the API a user has, so it works the same on every target (stacks/target.ts).
import { mergeTests, type BrowserContextOptions, type Page } from "@playwright/test";
import { createHash, randomBytes } from "node:crypto";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { test as agentTest } from "../../fixtures/agents";
import { freshUser, signIn, test as consoleTest } from "../../fixtures/console";
import { hostedAccount, hostedSignIn } from "../../fixtures/hosted-sign-in";
import { consoleHome, signInHere, signUpHere } from "../../fixtures/selfhost";
import { Workspace, type Caller } from "../../fixtures/workspace";
import { TARGET } from "../../stacks/target";
import { expect } from "@playwright/test";

/** The agents' fixtures (gateways, upstream mocks) and the console's guard in one `test`. */
export const test = mergeTests(consoleTest, agentTest).extend<{ me: Owner }>({
  /** The target's owner, signed in on `page`; what they made through the API is deleted after the test. */
  me: async ({ page }, use) => {
    const me = await owner(page);
    await use(me);
    await me.tidy();
  },
});
export { expect } from "@playwright/test";

/** A value like a real key's, never printed. */
export const value = () => `e2e-${randomBytes(16).toString("hex")}`;

type User = { email: string; password: string };
export type Owner = {
  user: User;
  /** Their workspace's id. */
  org: string;
  /** The API as they use it, signed in as their console is. */
  api: Caller;
  /** Deletes what `api` made, where the workspace outlives the run. */
  tidy: () => Promise<void>;
};

/** Signs in the target's owner on `page`: a new user (or `known`), or the one owner a shared target has. */
export async function owner(page: Page, known?: User): Promise<Owner> {
  const api = asOwner(page);
  const orgs = page.waitForResponse((r) => new URL(r.url()).pathname === "/v1/orgs" && r.status() === 200, {
    timeout: 60_000,
  });
  orgs.catch(() => {}); // a sign-in that failed says why itself
  const user = await SIGN_IN[TARGET.name](page, known);
  const body = (await (await orgs).json()) as { items?: { id: string }[] } | { id: string }[];
  const org = (Array.isArray(body) ? body : (body.items ?? []))[0]?.id;
  if (!org) throw new Error("the user has no workspace");
  const tidy = async () => {
    if (!TARGET.shared) return;
    for (const path of api.made.splice(0).reverse()) {
      const r = await api.send(org, "DELETE", path);
      if (!r.ok() && r.status() !== 404) console.log(`left behind: ${path} (${r.status()})`);
    }
  };
  return { user, org, api, tidy };
}

const SIGN_IN: Record<typeof TARGET.name, (page: Page, known?: User) => Promise<User>> = {
  cloud: async (page, known) => {
    const user = known ?? (await freshUser("review"));
    await signIn(page, user);
    return user;
  },
  // The setup link makes the owner once; the install is thrown away with `--down`.
  onprem: async (page) => {
    const email = "owner@example.test";
    const link = `${process.env.E2E_ONPREM_DIR}/setup-link`;
    const done = `${link}.used`;
    if (existsSync(done)) {
      await page.goto("/");
      await signInHere(page, email);
    } else {
      await page.goto(readFileSync(link, "utf8").trim());
      await signUpHere(page, email);
      await expect(consoleHome(page)).toBeVisible();
      writeFileSync(done, "");
    }
    return { email, password: "" };
  },
  dev: async (page) => {
    const user = hostedAccount();
    await hostedSignIn(page, user);
    return user;
  },
};

/**
 * Calls the API as the user signed in on `page`: with the token their console sends, or its session cookie, which the
 * page's own requests carry. The two extra headers are what the API asks for with a cookie, and what a deployed API's
 * front door asks for with a body.
 */
function asOwner(page: Page): Caller & { made: string[] } {
  const auth: Record<string, string> = {};
  page.on("request", (r) => {
    if (!r.url().startsWith(`${TARGET.console}/v1/`)) return;
    for (const name of ["authorization", "x-locksmith-authorization"]) {
      const token = r.headers()[name];
      if (token) auth[name] = token;
    }
  });
  return {
    made: [],
    async send(org, method, path, data) {
      const body = data === undefined ? "" : JSON.stringify(data);
      for (let tries = 1; ; tries++) {
        const r = await page.context().request.fetch(`${TARGET.console}${path}`, {
          method,
          data: body || undefined,
          headers: {
            ...auth,
            ...(org ? { "x-locksmith-org": org } : {}),
            ...(body ? { "content-type": "application/json" } : {}),
            "x-locksmith-csrf": "1",
            "x-amz-content-sha256": createHash("sha256").update(body).digest("hex"),
          },
        });
        // A deployed API refuses calls over its concurrency for a moment.
        if (r.status() !== 429 || tries === 4) return r;
        await new Promise((ok) => setTimeout(ok, tries * 500));
      }
    },
  };
}

/** Fills the workspace: a project `app` with secrets, a binding and an agent with a grant. */
export async function fill({ api, org }: Owner, origin = "https://api.example.com") {
  // The production environment a new project starts with is the one the console opens.
  const w = await Workspace.ensure(api, org, "app", "production");
  await w.secret("DATABASE_URL", value());
  // A run that was stopped half-way on an install with one workspace left its key there, and a key has one binding.
  if (TARGET.shared) await w.remove("STRIPE_API_KEY");
  await w.agentsOnKey(origin, "STRIPE_API_KEY", value());
}

/** The screens the walk uses. */
export const SCREENS: Record<string, BrowserContextOptions> = {
  light: { viewport: { width: 1440, height: 900 } },
  dark: { viewport: { width: 1440, height: 900 }, colorScheme: "dark" },
  phone: { viewport: { width: 390, height: 844 }, isMobile: true, hasTouch: true },
};
