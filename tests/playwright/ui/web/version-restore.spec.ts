import { expect, open, reload, signIn, stamp, test } from "../../fixtures/console";

// Restore this version (free, point-in-time recovery P1): an older value comes back as a new version on top. The
// gateway opens and seals it again; the browser and the API never see it.
test("an older version is restored as a new version through the gateway, and nothing is rewritten", async ({
  page,
  calls,
}) => {
  const project = `undo-${stamp}`;
  const name = `TOKEN_${stamp.toUpperCase()}`;
  const value = `canary-${stamp}-restore`;
  const sent: string[] = [];
  page.on("request", (r) => {
    const body = r.postData();
    if (body) sent.push(body);
  });
  await signIn(page);
  await open(page, "#/projects");
  await page.getByRole("button", { name: "New project" }).first().click();
  const newProject = page.getByRole("dialog", { name: "New project" });
  await newProject.getByLabel("Name", { exact: true }).fill(project);
  await newProject.getByRole("button", { name: "Create project" }).click();
  await expect(page.getByText(`Created ${project}`, { exact: true })).toBeVisible();
  await open(page, `#/projects/${project}/settings`);
  await page.getByLabel("New environment name").fill("prod");
  await page.getByRole("button", { name: "Add environment" }).click();
  await expect(page.getByText("prod", { exact: true }).first()).toBeVisible();

  await open(page, `#/secrets/${project}/secrets/prod`);
  await page.getByRole("button", { name: "Add secret" }).click();
  await page.locator('input[name="name"]').fill(name);
  await page.locator('input[name="value"]').fill(value);
  const stored = page.waitForResponse((r) => r.url().endsWith("/sealed-versions"));
  await page.getByRole("button", { name: "Save secret" }).click();
  expect((await stored).status()).toBe(201);
  await expect(page.getByText(`Saved ${name}`)).toBeVisible();
  await expect(page.getByText(`Saved ${name}`)).toBeHidden();
  await page.getByRole("button", { name: `Actions for ${name}` }).click();
  await page.getByRole("menuitem", { name: "New version" }).click();
  await page.getByLabel("Value for v2").fill(`${value}-2`);
  const second = page.waitForResponse((r) => r.url().endsWith("/sealed-versions"));
  await page.getByRole("button", { name: "Save v2" }).click();
  expect((await second).status()).toBe(201);

  // Restore v1 from the secret's details: it comes back as v3. New version left the details open, and the name
  // button toggles them, so open them afresh after a reload.
  await reload(page);
  await open(page, `#/secrets/${project}/secrets/prod`);
  await page.getByRole("button", { name }).first().click();
  await page.getByRole("button", { name: "Restore v1" }).click();
  const restored = page.waitForResponse((r) => r.request().method() === "POST" && /\/restore/.test(r.url()));
  await page.getByRole("button", { name: "Restore as v3" }).click();
  expect((await restored).status()).toBe(201);
  await expect(page.getByText(`${name} is now v3, with the value of v1`)).toBeVisible();

  await reload(page);
  await open(page, `#/secrets/${project}/secrets/prod`);
  await expect(
    page.getByRole("row", { name: new RegExp(name) }).getByRole("cell", { name: "v3", exact: true }),
  ).toBeVisible();
  // The value never left the browser in the clear, and the restore sent none.
  expect(sent.filter((b) => b.includes(value))).toEqual([]);
  // No call read a value back.
  expect(calls.filter((c) => /^\d+ POST .*\/versions$/.test(c))).toEqual([]);
});
