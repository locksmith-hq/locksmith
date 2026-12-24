import { expect, newAgent, newProject, open, reload, signIn, stamp, test, USERS } from "../../fixtures/console";

test("sign in lands on the personal workspace, read from the API", async ({ page, calls }) => {
  await signIn(page);
  await expect(page.getByRole("heading", { level: 1, name: /home$/ })).toBeVisible();
  await expect(page.getByText(USERS.alice.email)).toBeVisible();
  // The console read the real organization, not sample data.
  expect(calls).toContain("200 GET /v1/orgs");
  expect(calls).toContain("200 GET /v1/projects");
  await expect(page.getByText("acme", { exact: false })).toHaveCount(0);
});

test("a project, its environment and an agent are saved and still there after a reload", async ({ page, calls }) => {
  const project = `shop-${stamp}`;
  const agent = `ci-${stamp}`;
  await signIn(page);

  await newProject(page, project);
  expect(calls).toContain("201 POST /v1/projects");

  await open(page, `#/projects/${project}/settings`);
  await page.getByLabel("New environment name").fill("prod");
  await page.getByRole("button", { name: "Add environment" }).click();
  await expect(page.getByText("prod", { exact: true }).first()).toBeVisible();
  await expect.poll(() => calls.some((c) => /^201 POST \/v1\/projects\/[^/]+\/environments$/.test(c))).toBe(true);

  await newAgent(page, agent);
  // The enrollment secret is the API's, shown once: never the sample placeholder, and never on the command line.
  const settings = page.getByRole("group", { name: `Settings for ${agent}` });
  await expect(settings).toContainText(
    /LOCKSMITH_AGENT_ID=agt_(?!Sample)\w+\s*LOCKSMITH_ENROLLMENT_SECRET=lse_(?!sample)/,
  );
  await page.getByRole("radio", { name: "With the smith CLI" }).click();
  await expect(page.getByText(/smith login --agent/)).toBeVisible();
  await expect(page.getByText(/smith login --agent/)).not.toContainText("lse_");
  await expect(page.getByRole("textbox", { name: `Access key for ${agent}` })).toHaveValue(/^lse_(?!sample)/);

  await reload(page);
  await open(page, "#/projects");
  await expect(page.getByText(project)).toBeVisible();
  await open(page, `#/projects/${project}/settings`);
  await expect(page.getByText("prod", { exact: true }).first()).toBeVisible();
  await open(page, "#/access/agents");
  await expect(page.getByText(agent).first()).toBeVisible();
});

test("a secret's value is sealed in the browser: add, new version, still there after a reload, delete", async ({
  page,
  calls,
}) => {
  const project = `vault-${stamp}`;
  const name = `API_KEY_${stamp.toUpperCase()}`;
  // A canary: it must never appear in any request the browser sends, only its ciphertext.
  const value = `canary-${stamp}-e2e-value`;
  const sent: string[] = [];
  page.on("request", (r) => {
    const body = r.postData();
    if (body) sent.push(body);
  });
  await signIn(page);
  await newProject(page, project);
  await open(page, `#/projects/${project}/settings`);
  await page.getByLabel("New environment name").fill("prod");
  await page.getByRole("button", { name: "Add environment" }).click();
  await expect(page.getByText("prod", { exact: true }).first()).toBeVisible();

  await open(page, `#/secrets/${project}/secrets/prod`);
  await page.getByRole("button", { name: "Add secret" }).click();
  await page.getByRole("dialog").getByRole("textbox", { name: /^Name/ }).fill(name);
  await page.getByLabel("Value", { exact: true }).fill(value);
  const stored = page.waitForResponse((r) => r.url().endsWith("/sealed-versions"));
  await page.getByRole("button", { name: "Save secret" }).click();
  expect((await stored).status()).toBe(201);
  await expect(page.getByRole("button", { name }).first()).toBeVisible();
  // The confirmation stacks in the corner where the row's menu opens: let it go, as a person would, before using the menu.
  await expect(page.getByText(`Saved ${name}`)).toBeVisible();
  await expect(page.getByText(`Saved ${name}`)).toBeHidden();
  expect(calls.some((c) => /^200 GET \/v1\/projects\/[^/]+\/environments\/[^/]+\/seal-key$/.test(c))).toBe(true);

  // A new version, sealed the same way, started from the row's menu.
  await page.getByRole("button", { name: `Actions for ${name}` }).click();
  await page.getByRole("menuitem", { name: "New version" }).click();
  await page.getByLabel("Value for v2").fill(`${value}-2`);
  const second = page.waitForResponse((r) => r.url().endsWith("/sealed-versions"));
  await page.getByRole("button", { name: "Save v2" }).click();
  expect((await second).status()).toBe(201);

  await reload(page);
  await open(page, `#/secrets/${project}/secrets/prod`);
  await expect(
    page.getByRole("row", { name: new RegExp(name) }).getByRole("cell", { name: "v2", exact: true }),
  ).toBeVisible();

  // The value never left the browser in the clear; no call read a value back.
  expect(sent.filter((b) => b.includes(value))).toEqual([]);
  expect(calls.filter((c) => /^\d+ POST .*\/versions$/.test(c))).toEqual([]);

  // Delete: type the name to confirm. The dialog stays open, its button spinning, until the API answers.
  await page.getByRole("button", { name }).first().click();
  await page.getByRole("button", { name: "Delete secret" }).click();
  const dialog = page.getByRole("alertdialog");
  await dialog.getByLabel(/to confirm/).fill(name);
  const deleted = page.waitForResponse((r) => r.request().method() === "DELETE" && /\/secrets\/[^/]+$/.test(r.url()));
  await dialog.getByRole("button", { name: "Delete secret" }).click();
  expect((await deleted).status()).toBe(204);
  await expect(dialog).toBeHidden();
  await expect(page.getByText(`No secrets in prod yet`)).toBeVisible();
  await reload(page);
  await open(page, `#/secrets/${project}/secrets/prod`);
  await expect(page.getByText(`No secrets in prod yet`)).toBeVisible();
});

test("a key file keeps its line breaks, and a known key's binding shows without a reload", async ({ page }) => {
  const project = `keys-${stamp}`;
  await signIn(page);
  await newProject(page, project);
  // A new project opens where work starts, not on production.
  await expect(page.getByRole("button", { name: /^Environment: development/ })).toBeVisible();

  const add = async (name: string, value: string) => {
    await page.getByRole("button", { name: "Add secret" }).click();
    const dialog = page.getByRole("dialog");
    await dialog.getByLabel("Name", { exact: true }).fill(name);
    await dialog.getByLabel("Value", { exact: true }).fill(value);
    return dialog;
  };
  const file = await add("KEY_FILE", "line-1\nline-2\nline-3\n");
  await expect(file.getByText("3 lines, saved with its line breaks.")).toBeVisible();
  await file.getByRole("button", { name: "Save secret" }).click();
  await expect(page.getByRole("button", { name: "KEY_FILE" }).first()).toBeVisible();

  // A name already taken is said beside the name, and the value stays.
  const again = await add("KEY_FILE", "another");
  await expect(again.getByText(/development already has KEY_FILE/)).toBeVisible();
  await expect(again.getByRole("button", { name: "Save secret" })).toBeDisabled();
  await again.getByRole("button", { name: "Cancel" }).click();

  await open(page, "#/access/bindings");
  await expect(page.getByRole("heading", { level: 1 })).toBeVisible();
  await open(page, `#/secrets/${project}/secrets`);
  const github = await add("GITHUB_TOKEN", `ghp_${"x".repeat(36)}`);
  await github.getByRole("button", { name: "Save secret" }).click();
  await expect(page.getByRole("button", { name: "GITHUB_TOKEN" }).first()).toBeVisible();
  await open(page, "#/access/bindings");
  await expect(page.locator("main")).toContainText("api.github.com");
});
