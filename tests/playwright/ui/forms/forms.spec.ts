// Nobody scrolls to fill in a form (AGENTS.md, UI rules): every form modal of the console opens here on sample data, at
// 1280x720, and each of its steps must fit. A new form modal fails the last test until it is listed in FORMS.
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { expect, test, type Locator, type Page } from "@playwright/test";

const CONSOLE = fileURLToPath(new URL("../../../../apps/web/src/console/", import.meta.url));

/** Forms drawn from source; the dev server serves it from its place in the repository. */
const MOUNT = `/@fs${fileURLToPath(new URL("./mount.tsx", import.meta.url))}`;
const mounted = (page: Page) =>
  page.evaluate(async (url) => ({ providers: (await import(url)).providers as { id: string; name: string }[] }), MOUNT);

interface Form {
  /** The file under apps/web/src/console that draws it. */
  file: string;
  name: string;
  at: string;
  /** From the page to the open form: the names of the buttons and menu items to press, in order. */
  open: (string | RegExp)[];
  /** Choices that show more fields. Every step is measured again after each `measure()`. */
  fill?: (form: Locator, page: Page, measure: () => Promise<void>) => Promise<void>;
}

const button = (l: Locator, name: string | RegExp) => l.getByRole("button", { name, exact: true });
const next = (form: Locator) => button(form, "Next").click();
const pick = async (form: Locator, page: Page, field: string, option: string | RegExp) => {
  await form.getByRole("combobox", { name: field }).click();
  await page.getByRole("option", { name: option }).first().click();
};
/** Ticks the first `n` results of a search list, one after the other: a picked one leaves the list. */
const tick = async (form: Locator, list: string, n: number) => {
  const options = form.getByRole("listbox", { name: list }).or(form.locator(`[cmdk-root]:visible`)).getByRole("option");
  for (let i = 0; i < n; i++) await options.first().click();
};

const FORMS: Form[] = [
  {
    file: "Sharing.tsx",
    name: "Share a secret",
    at: "#/sharing",
    open: ["Share a secret"],
    fill: async (form, _page, measure) => {
      await next(form);
      await form.getByRole("checkbox", { name: "No expiration" }).click();
      await measure();
    },
  },
  {
    file: "Sharing.tsx",
    name: "Share a production secret",
    at: "#/secrets/acme-api/secrets/production",
    open: ["Actions for STRIPE_SECRET_KEY", "Share by link"],
  },
  {
    file: "Grants.tsx",
    name: "Give access",
    at: "#/access/grants",
    open: ["Give access"],
    fill: async (form, _page, measure) => {
      await tick(form, "Search users and agents", 4);
      await measure();
      await next(form);
      await tick(form, "Search keys, environments and projects", 4);
      await measure();
    },
  },
  {
    file: "NewAgent.tsx",
    name: "New agent",
    at: "#/access/agents",
    open: ["New agent"],
    fill: async (form, _page, measure) => {
      await form.getByLabel("Name").fill("ci-nightly");
      await form.getByLabel("Purpose").fill("Runs the tests");
      await next(form);
      await button(form, "Skip").click();
      await tick(form, "Search keys, environments and projects", 4);
      await measure();
      await next(form);
      await form.getByRole("radio", { name: "Pick a date" }).click();
      await measure();
    },
  },
  { file: "AgentPlatforms.tsx", name: "Add platform", at: "#/access/platforms", open: ["Add platform"] },
  {
    file: "AgentLimits.tsx",
    name: "Limit an agent (one rule; the ones a user adds make it longer)",
    at: "#/access/agents",
    open: [/^ci-deploy/, "Limit what this agent can do"],
  },
  { file: "AgentSignInCard.tsx", name: "Agent sign-in length", at: "#/access/settings", open: ["Change"] },
  { file: "HoldsCard.tsx", name: "Pause activity", at: "#/settings/controls", open: ["Pause activity"] },
  { file: "Console.tsx", name: "Add a secret", at: "#/secrets/acme-api/secrets/production", open: ["Add secret"] },
  {
    file: "Console.tsx",
    name: "New version",
    at: "#/secrets/acme-api/secrets/production",
    open: ["Actions for STRIPE_SECRET_KEY", "New version"],
  },
  { file: "Console.tsx", name: "New project", at: "#/projects", open: ["New project"] },
  {
    file: "pages/bindings.tsx",
    name: "Add a binding",
    at: "#/access/bindings",
    open: ["Add a binding"],
    fill: async (form, page, measure) => {
      await form.getByRole("option").first().click();
      await measure();
      await next(form);
      for (const kind of [/^Git/, /^AWS/, /^HTTP/]) {
        await form.getByRole("radio", { name: kind }).click();
        await measure();
      }
      await form.getByLabel("Address").fill("api.example.com");
      await next(form);
      for (const auth of [/^API key/, /^Custom/, /^Basic/, /query/i, /^OAuth/]) {
        await form.getByRole("radio", { name: auth }).first().click();
        await measure();
      }
      void page;
    },
  },
  {
    file: "pages/mcp-servers.tsx",
    name: "Add a custom server",
    at: "#/access/mcp-servers",
    open: ["Add server", /^Custom server/],
    fill: async (form, page, measure) => {
      await form.getByLabel("Name").fill("Team notes");
      await form.getByLabel("Address", { exact: true }).fill("https://mcp.example.com/mcp");
      await next(form);
      await form.getByRole("radio", { name: "Secret in a header" }).click();
      await measure();
      void page;
    },
  },
  {
    file: "pages/mcp-servers.tsx",
    name: "Connect a server from the directory",
    at: "#/access/mcp-servers",
    open: ["Add server", /^Stripe/, "Connect"],
  },
  {
    file: "pages/mcp-servers.tsx",
    name: "Add an exception",
    at: "#/access/mcp-servers/srv-github/rules",
    open: ["Add an exception"],
    fill: async (form, page, measure) => {
      await pick(form, page, "For", "An agent");
      await form.getByRole("radio", { name: "Specific tools" }).click();
      await measure();
      await form.getByRole("radio", { name: "All tools" }).click();
      await pick(form, page, "Agent", /./);
      await next(form);
      await form.getByRole("radio", { name: /^Deny/ }).click();
      await measure();
      await next(form);
      await expect(form.getByRole("region", { name: "What changes" })).not.toContainText("Checking");
      await measure();
    },
  },
  {
    file: "pages/mcp-servers.tsx",
    name: "Change the default access",
    at: "#/access/mcp-servers/srv-github/rules",
    open: ["Change defaults"],
    fill: async (form, page, measure) => {
      const first = form.getByRole("combobox").first();
      await first.click();
      await page.locator("[role=option][aria-selected=false]:not([data-disabled])").first().click();
      await expect(form.getByRole("region", { name: "What changes" })).not.toContainText("Checking");
      await measure();
    },
  },
  { file: "pages/certs.tsx", name: "New authority", at: "#/app/certs/authorities", open: ["New authority"] },
  { file: "pages/certs.tsx", name: "Issue a certificate", at: "#/app/certs/certificates", open: ["Issue certificate"] },
  { file: "pages/lifecycle.tsx", name: "Add a sync", at: "#/projects/acme-api/integrations", open: ["Add sync"] },
  { file: "pages/kms.tsx", name: "Create a key", at: "#/app/keys/keys", open: ["Create key"] },
  { file: "pages/kms.tsx", name: "Add a client", at: "#/app/keys/clients", open: ["Add client"] },
  { file: "pages/broker.tsx", name: "Add a resource", at: "#/app/broker/resources", open: ["Add resource"] },
  { file: "pages/broker.tsx", name: "Add an account", at: "#/app/broker/accounts", open: ["Add account"] },
  { file: "pages/broker.tsx", name: "Change access", at: "#/app/broker/accounts", open: [/^Change access for admin/] },
  { file: "pages/broker.tsx", name: "Start a session", at: "#/app/broker/sessions", open: ["Start a session"] },
  { file: "pages/security.tsx", name: "Add a source", at: "#/app/scan/sources", open: ["Add a source"] },
  { file: "pages/access.tsx", name: "Add machine", at: "#/secrets/acme-api/machines", open: ["Add machine"] },
  {
    file: "Environments.tsx",
    name: "Add an environment",
    at: "#/environments",
    open: ["Add environment"],
  },
];

async function show(page: Page, at: string) {
  // The setup guide covers part of the page.
  await page.addInitScript(() => localStorage.setItem("locksmith.console.onboarding", '{"Acme":"off"}'));
  await page.goto(`/${at}`);
  await page.locator("main").first().waitFor();
}

/**
 * Forms no test here opens, by file, and why. A page's own form may scroll with its page. One in a modal belongs in
 * FORMS; only a form of a few fields that sample data cannot open may stay out.
 */
const NOT_OPENED: Record<string, [count: number, why: string]> = {
  "AgentBlock.tsx": [1, "one field, the time"],
  "Authenticator.tsx": [1, "one field, the code; needs the API"],
  "Console.tsx": [3, "on the project's, workspace's and user's settings pages"],
  "Diagnostics.tsx": [1, "a format and a time range; needs the API"],
  "EmailCode.tsx": [1, "one field, the code; on the sign-in page"],
  "Environments.tsx": [1, "on the environment's settings page"],
  "FirstWorkspace.tsx": [1, "a page"],
  "GithubAppCard.tsx": [1, "one field, the organization; needs the API"],
  "Grants.tsx": [2, "one field, how long the grant lasts"],
  "KubernetesClusters.tsx": [1, "a name and an environment; needs the API"],
  "PasswordReset.tsx": [2, "a page"],
  "Settings.tsx": [1, "on the settings page"],
  "ShareConnection.tsx": [1, "the list of projects to share with; needs the API"],
  "SignIn.tsx": [1, "a page"],
  "pages/broker.tsx": [1, "on the settings page"],
  "pages/certs.tsx": [2, "one or two fields: a reason, and the name to confirm"],
  "pages/kms-live.tsx": [2, "a settings page, and the same form as Create a key; needs the API"],
  "pages/kms.tsx": [1, "on the settings page"],
  "pages/mcp-servers.tsx": [1, "on the server's settings page"],
  "pages/security.tsx": [2, "on the page"],
  "pages/securityDetail.tsx": [1, "one field, the reason"],
  "pages/syncs.tsx": [1, "one switch; needs the API"],
};

/** Every step of the open form that is taller than its room, as "Limits: 812px of fields in 475px". */
const tooLong = (page: Page) =>
  page.evaluate(() => {
    const body = [...document.querySelectorAll<HTMLElement>("[data-slot=modal-body]")].at(-1);
    // A form on the kit's plain dialog, with no body that scrolls: the dialog itself must fit the window.
    if (!body) {
      const dialog = [...document.querySelectorAll<HTMLElement>("[role=dialog]")].at(-1)!;
      return dialog.scrollHeight > window.innerHeight ? [`the dialog: ${dialog.scrollHeight}px`] : [];
    }
    const names = [...(body.closest("[role=dialog]")?.querySelectorAll("[data-slot=stepper] li") ?? [])];
    const steps = [...body.querySelectorAll<HTMLElement>("[data-form-step]")];
    const measure = (name: string) =>
      body.scrollHeight > body.clientHeight + 1 ? [`${name}: ${body.scrollHeight}px in ${body.clientHeight}px`] : [];
    if (steps.length < 2) return measure("the form");
    // Each step in turn, whether or not the ones before it are filled in; then back to the one that was open.
    const open = steps.findIndex((s) => !s.hidden);
    const long = steps.flatMap((_, i) => {
      steps.forEach((s, j) => (s.hidden = i !== j));
      return measure(names[i]?.textContent ?? `step ${i + 1}`);
    });
    steps.forEach((s, j) => (s.hidden = j !== open));
    return long;
  });

const fits = async (page: Page, what: string) =>
  expect
    .soft(await tooLong(page), `${what}: split the fields into steps (FormSteps), or into more of them`)
    .toEqual([]);

for (const f of FORMS)
  test(`${f.name} fits`, async ({ page }) => {
    await show(page, f.at);
    for (const name of f.open)
      await page
        .getByRole("button", { name, exact: true })
        .or(page.getByRole("menuitem", { name, exact: true }))
        .first()
        .click();
    const form = page.getByRole("dialog").last();
    await expect(form.locator("input, textarea, [role=combobox], [role=radio]").first()).toBeAttached();
    await fits(page, f.name);
    await f.fill?.(form, page, () => fits(page, f.name));
  });

test("connecting each system fits", async ({ page }) => {
  await show(page, "#/integrations");
  await button(page.locator("main"), "Add connection").click();
  const { providers } = await mounted(page);
  for (const p of providers) {
    const list = page.getByRole("dialog", { name: "Add a connection" });
    await list.getByRole("textbox").fill(p.name);
    await list
      .getByRole("button")
      .filter({ has: page.getByText(p.name, { exact: true }) })
      .click();
    const form = page.getByRole("form", { name: `Connect ${p.name}` });
    await expect(form).toBeVisible();
    await fits(page, `Connect ${p.name}`);
    const advanced = button(form, "Advanced settings");
    if (await advanced.isVisible()) {
      await advanced.click();
      await fits(page, `Connect ${p.name}, advanced settings open`);
    }
    await button(form, "Back").click();
  }
});

// These need an API to open in the console, so they are drawn alone (mount.tsx).
test("adding a sync to each system fits", async ({ page }) => {
  await show(page, "#/integrations");
  const { providers } = await mounted(page);
  for (const p of providers) {
    await page.evaluate(async ([url, id]) => (await import(url!)).addSync(id), [MOUNT, p.id] as const);
    await expect(page.getByRole("form", { name: "Add a sync" })).toBeVisible();
    await fits(page, `Add a sync to ${p.name}`);
    await page.evaluate(async (url) => (await import(url)).clear(), MOUNT);
  }
});

test("signing in to a cloud with a role fits", async ({ page }) => {
  await show(page, "#/integrations");
  for (const cloud of ["aws", "gcp"]) {
    await page.evaluate(async ([url, c]) => (await import(url!)).cloudSignIn(c), [MOUNT, cloud] as const);
    await expect(page.getByRole("dialog")).toBeVisible();
    await fits(page, `Connect ${cloud} with a role`);
    await page.evaluate(async (url) => (await import(url)).clear(), MOUNT);
  }
});

test("every form of the console is checked here", () => {
  const files = readdirSync(CONSOLE, { recursive: true, encoding: "utf8" }).filter(
    (f) => f.endsWith(".tsx") && !f.endsWith(".test.tsx") && !f.startsWith("paid/") && f !== "FormSteps.tsx",
  );
  // A file may be listed more often than it has forms: one form opened in several ways.
  const OPENED_TWICE: Record<string, number> = { "pages/mcp-servers.tsx": 1, "Sharing.tsx": 1 };
  const DRAWN_ELSEWHERE: Record<string, number> = { "AddConnection.tsx": 1, "pages/syncs.tsx": 1 };
  const problems = files.flatMap((file) => {
    const has = readFileSync(join(CONSOLE, file), "utf8").match(/<(form|FormSteps)\s/g)?.length ?? 0;
    const checked =
      FORMS.filter((f) => f.file === file).length -
      (OPENED_TWICE[file] ?? 0) +
      (DRAWN_ELSEWHERE[file] ?? 0) +
      (NOT_OPENED[file]?.[0] ?? 0);
    return has === checked ? [] : [`${file} has ${has} forms, ${checked} listed`];
  });
  expect(problems, "list a new form modal in FORMS, or in NOT_OPENED with a reason").toEqual([]);
});
