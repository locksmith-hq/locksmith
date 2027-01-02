// Nobody scrolls to fill in a form (AGENTS.md, UI rules): every form modal of the console opens here on sample data, at
// 1280x720, and each of its steps must fit. A new form modal fails the last test until it is listed in FORMS.
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { expect, test, type Locator, type Page } from "@playwright/test";
import { button, eachFits, fits, show, type Form } from "./fit";

const CONSOLE = fileURLToPath(new URL("../../../../apps/web/src/console/", import.meta.url));

/** Forms drawn from source; the dev server serves it from its place in the repository. */
const MOUNT = `/@fs${fileURLToPath(new URL("./mount.tsx", import.meta.url))}`;
const mounted = (page: Page) =>
  page.evaluate(async (url) => ({ providers: (await import(url)).providers as { id: string; name: string }[] }), MOUNT);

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
    file: "CloudRole.tsx",
    name: "Add a cloud role",
    at: "#/secrets/acme-api/secrets/development",
    open: ["Add cloud role"],
    fill: async (form, _page, measure) => {
      await form.getByLabel("Name").fill("9 not a name");
      await measure();
    },
  },
  {
    file: "Database.tsx",
    name: "Add a database",
    at: "#/secrets/acme-api/secrets/development",
    open: ["Add database"],
    fill: async (form, _page, measure) => {
      await next(form);
      await measure();
      await form.getByLabel("Name").fill("shop db");
      await form.getByLabel("Host").fill("db.example.com");
      await form.getByLabel("Database", { exact: true }).fill("shop");
      await next(form);
      await form.getByRole("button", { name: "Add database" }).click();
      await measure();
    },
  },
  {
    file: "SshServer.tsx",
    name: "Add an SSH server",
    at: "#/secrets/acme-api/secrets/development",
    open: ["Add SSH server"],
    fill: async (form, _page, measure) => {
      await next(form);
      await measure();
      await form.getByLabel("Name").fill("web 1");
      await form.getByLabel("Host").fill("web-1.example.com");
      await form.getByLabel("User").fill("deploy");
      await next(form);
      await next(form);
      await measure();
      await form
        .getByLabel("The server's public key")
        .fill("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBhosthosthosthosthosthosthosthosthosthost");
      await next(form);
      await measure();
      await form.getByRole("radio", { name: "Existing key" }).click();
      await form.getByLabel("Private key").fill("not a key");
      await measure();
    },
  },
  {
    file: "GiveAccess.tsx",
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
  {
    file: "ApiKeys.tsx",
    name: "New API key",
    at: "#/account",
    open: ["New API key"],
    fill: async (form, _page, measure) => {
      await form.getByLabel("Name").fill("nightly");
      await next(form);
      await form.getByRole("radio", { name: "Chosen projects" }).click();
      await measure();
      await form.getByRole("radio", { name: "All my projects" }).click();
      await next(form);
      await measure();
    },
  },
  {
    file: "ApiKeys.tsx",
    name: "Replace an API key",
    at: "#/account",
    open: ["Actions for laptop scripts", "Replace"],
  },
  {
    file: "ApiKeys.tsx",
    name: "Shorter expiry for API keys",
    at: "#/api-keys",
    open: ["Longest expiry", "30 days"],
  },
  { file: "AgentPlatforms.tsx", name: "Add platform", at: "#/access/platforms", open: ["Add platform"] },
  {
    file: "AgentLimits.tsx",
    name: "Limit an agent (one rule; the ones a user adds make it longer)",
    at: "#/access/agents",
    open: [/^ci-deploy/, "Limit what this agent can do"],
    fill: async (form, _page, measure) => {
      await form.getByRole("radio", { name: /^Ask before deletes/ }).click();
      await measure();
      // Custom rules start from the choice they replace: none here, so that the one rule is the one added.
      await form.getByRole("radio", { name: /^Everything/ }).click();
      await form.getByRole("radio", { name: /^Custom rules/ }).click();
      await measure();
      await next(form);
      await measure();
      await next(form);
      await button(form, "Add a rule").click();
      await measure();
    },
  },
  {
    file: "AgentLimits.tsx",
    name: "Limit the agents of an environment",
    at: "#/projects/acme-api/settings",
    open: ["Actions for production", "Limit agents"],
    fill: async (form, _page, measure) => {
      // Everything before custom, so that no rule is there yet.
      for (const choice of [/^Read only/, /^Everything/, /^Custom rules/]) {
        await form.getByRole("radio", { name: choice }).click();
        await measure();
      }
    },
  },
  {
    file: "AskForAccess.tsx",
    name: "Ask for access",
    at: "#/approvals",
    open: ["Ask for access"],
    fill: async (form, _page, measure) => {
      // Nothing chosen: the step says so.
      await next(form);
      await measure();
      // An MCP server has other fields.
      await form.getByRole("radio", { name: /^An MCP server/ }).click();
      await measure();
      await form.getByRole("radio", { name: /^Secrets/ }).click();
      await form.getByRole("radio", { name: /^The whole environment/ }).click();
      await next(form);
      await measure();
    },
  },
  { file: "AccessRequests.tsx", name: "Approve a request", at: "#/approvals", open: ["Approve"] },
  {
    file: "AccessRequests.tsx",
    name: "Ask for more time",
    at: "#/approvals",
    open: [/Set up the new checkout/, "Ask for more time"],
  },
  { file: "AgentSignInCard.tsx", name: "Agent sign-in length", at: "#/access/settings", open: ["Change"] },
  { file: "HoldsCard.tsx", name: "Pause activity", at: "#/settings/controls", open: ["Pause activity"] },
  { file: "Project.tsx", name: "Add a secret", at: "#/secrets/acme-api/secrets/production", open: ["Add secret"] },
  {
    file: "SecretDetail.tsx",
    name: "New version",
    at: "#/secrets/acme-api/secrets/production",
    open: ["Actions for STRIPE_SECRET_KEY", "New version"],
  },
  { file: "Projects.tsx", name: "New project", at: "#/projects", open: ["New project"] },
  {
    file: "pages/bindings/BindingPanel.tsx",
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
      await form.getByRole("radio", { name: /^PostgreSQL/ }).click();
      await next(form);
      await measure();
      await form.getByLabel("Host").fill("db.example.com");
      await form.getByLabel("Database", { exact: true }).fill("shop");
      await next(form);
      await next(form);
      await measure();
      await form.getByRole("button", { name: "Back" }).click();
      await form.getByRole("radio", { name: /^HTTP/ }).click();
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
    file: "pages/mcp-servers/ConnectModal.tsx",
    name: "Add a custom server",
    at: "#/access/mcp-servers",
    open: ["Add server", /^Custom server/],
    fill: async (form, page, measure) => {
      await form.getByLabel("Name").fill("Team notes");
      await form.getByLabel("Address", { exact: true }).fill("https://mcp.example.com/mcp");
      await next(form);
      await measure();
      await form.getByRole("radio", { name: "Header" }).click();
      await measure();
      void page;
    },
  },
  {
    file: "pages/mcp-servers/ConnectModal.tsx",
    name: "Connect a server from the directory",
    at: "#/access/mcp-servers",
    open: ["Add server", /^Stripe/, "Connect"],
    fill: async (form, page, measure) => {
      await next(form);
      const header = form.getByRole("radio", { name: "Header" });
      if (await header.count()) await header.click();
      await measure();
      // The tallest state: the hint gives way to the message that no secret is chosen.
      await next(form);
      await measure();
      void page;
    },
  },
  {
    file: "pages/McpAccounts.tsx",
    name: "Rename account",
    at: "#/access/mcp-servers/srv-notion/accounts",
    open: ["Actions for Work", "Rename"],
  },
  {
    file: "pages/mcp-servers/RuleModal.tsx",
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
    file: "pages/mcp-servers/RulesTab.tsx",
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
  {
    file: "pages/McpToolChanges.tsx",
    name: "Add a change exception",
    at: "#/access/mcp-servers/srv-github/controls",
    open: ["Add a change exception"],
    fill: async (form, page, measure) => {
      await form.getByRole("button", { name: "Add exception" }).click();
      await expect(form.getByText("Choose who the exception is for.")).toBeVisible();
      await measure();
      void page;
    },
  },
  {
    file: "pages/certs/Authorities.tsx",
    name: "New authority",
    at: "#/app/certs/authorities",
    open: ["New authority"],
  },
  {
    file: "pages/certs/IssueDialog.tsx",
    name: "Issue a certificate",
    at: "#/app/certs/certificates",
    open: ["Issue certificate"],
  },
  { file: "pages/lifecycle.tsx", name: "Add a sync", at: "#/projects/acme-api/integrations", open: ["Add sync"] },
  { file: "pages/kms.tsx", name: "Create a key", at: "#/app/keys/keys", open: ["Create key"] },
  { file: "pages/kms/Clients.tsx", name: "Add a client", at: "#/app/keys/clients", open: ["Add client"] },
  { file: "pages/broker/Resources.tsx", name: "Add a resource", at: "#/app/broker/resources", open: ["Add resource"] },
  { file: "pages/broker/Accounts.tsx", name: "Add an account", at: "#/app/broker/accounts", open: ["Add account"] },
  {
    file: "pages/broker/Accounts.tsx",
    name: "Change access",
    at: "#/app/broker/accounts",
    open: [/^Change access for admin/],
  },
  {
    file: "pages/broker/StartPanel.tsx",
    name: "Start a session",
    at: "#/app/broker/sessions",
    open: ["Start a session"],
  },
  { file: "pages/security.tsx", name: "Add a repository", at: "#/app/scan/sources", open: ["Add repository"] },
  {
    file: "pages/securityFinding.tsx",
    name: "Mark as not a secret",
    at: "#/app/scan/findings/fnd_3",
    open: ["Not a secret"],
  },
  {
    file: "pages/access.tsx",
    name: "Add machine identity",
    at: "#/secrets/acme-api/machines",
    open: ["Add machine identity"],
  },
  {
    file: "Environments.tsx",
    name: "Add an environment",
    at: "#/environments",
    open: ["Add environment"],
  },
  {
    file: "ServiceAccountForms.tsx",
    name: "New service account",
    at: "#/service-accounts",
    open: ["New service account"],
  },
  {
    file: "ServiceAccountForms.tsx",
    name: "Add an OIDC trust",
    at: "#/service-accounts/svc_shop",
    open: ["Add OIDC trust"],
    fill: async (form, page, measure) => {
      // Every field with its message under it, for each platform.
      await button(form, "Add trust").click();
      await measure();
      for (const platform of ["GitHub Actions", "GitLab CI/CD", "HCP Terraform", "Other OIDC issuer"]) {
        await pick(form, page, "Platform", platform);
        await measure();
      }
    },
  },
  {
    file: "ServiceAccountForms.tsx",
    name: "Give secret access",
    at: "#/service-accounts/svc_shop",
    open: ["Give access"],
  },
  {
    file: "ServiceAccountApi.tsx",
    name: "Change API access",
    at: "#/service-accounts/svc_shop",
    open: ["Change access"],
  },
  {
    file: "ServiceAccountApi.tsx",
    name: "New service account API key",
    at: "#/service-accounts/svc_shop",
    open: ["New API key"],
  },
];

/**
 * Forms no test here opens, by file, and why. A page's own form may scroll with its page. One in a modal belongs in
 * FORMS; only a form of a few fields that sample data cannot open may stay out.
 */
const NOT_OPENED: Record<string, [count: number, why: string]> = {
  "Account.tsx": [1, "on the user's settings page"],
  "ProjectSettings.tsx": [1, "on the project's settings page"],
  "WorkspaceMenu.tsx": [1, "a page"],
  "AgentBlock.tsx": [1, "one field, the time"],
  "Authenticator.tsx": [1, "one field, the code; needs the API"],
  "Diagnostics.tsx": [1, "a format and a time range; needs the API"],
  "EmailCode.tsx": [1, "one field, the code; on the sign-in page"],
  "Environments.tsx": [1, "on the environment's settings page"],
  "FirstWorkspace.tsx": [1, "a page"],
  "GithubAppCard.tsx": [1, "one field, the organization; needs the API"],
  "PeopleGrants.tsx": [2, "one field, how long the grant lasts"],
  "KubernetesClusters.tsx": [1, "a name and an environment; needs the API"],
  "PasswordReset.tsx": [2, "a page"],
  "ServiceAccounts.tsx": [1, "one field, the new name"],
  "Settings.tsx": [1, "on the settings page"],
  "ShareConnection.tsx": [1, "the list of projects to share with; needs the API"],
  "SignIn.tsx": [1, "a page"],
  "pages/broker/BrokerSettings.tsx": [1, "on the settings page"],
  "pages/certs/CertDetail.tsx": [
    1,
    "one or two fields: a reason, and the name to confirm; used to revoke and to disable",
  ],
  "pages/kms-live.tsx": [1, "the same form as Create a key; needs the API"],
  "pages/kms-live/Settings.tsx": [1, "a settings page; needs the API"],
  "pages/kms/Settings.tsx": [1, "on the settings page"],
  "pages/mcp-servers/ServerSettings.tsx": [1, "on the server's settings page"],
  "pages/security.tsx": [1, "on the page"],
  "pages/syncs.tsx": [1, "one switch; needs the API"],
};

eachFits(FORMS);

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

test("connecting each system from a project's page fits", async ({ page }) => {
  await show(page, "#/integrations");
  const { providers } = await mounted(page);
  for (const p of providers) {
    await page.evaluate(async ([url, id]) => (await import(url!)).connectInProject(id), [MOUNT, p.id] as const);
    await page.getByRole("dialog").getByRole("region").getByRole("button").first().click();
    await expect(page.getByRole("form", { name: `Connect ${p.name}` })).toBeVisible();
    await expect(page.getByRole("combobox", { name: "Project" })).toHaveCount(0);
    await fits(page, `Connect ${p.name} for a project`);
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
  const OPENED_TWICE: Record<string, number> = {
    "AgentLimits.tsx": 1,
    "pages/mcp-servers/ConnectModal.tsx": 1,
    "Sharing.tsx": 1,
  };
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
