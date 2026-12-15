import { expect, open, reload, signIn, stamp, test } from "../../fixtures/console";

test("a machine signs in as an agent: add a GitHub Actions workload identity, see it after a reload, revoke it", async ({
  page,
}) => {
  const project = `ci-${stamp}`;
  const agent = `deployer-${stamp}`;
  const machine = `release-${stamp}`;
  await signIn(page);

  await open(page, "#/projects");
  await page.getByRole("button", { name: "New project" }).first().click();
  const newProject = page.getByRole("dialog", { name: "New project" });
  await newProject.getByLabel("Name", { exact: true }).fill(project);
  await newProject.getByRole("button", { name: "Create project" }).click();
  // The dialog closes and opens the new project.
  await expect(page.getByText(`Created ${project}`, { exact: true })).toBeVisible();
  await open(page, "#/access/agents");
  await page.getByRole("button", { name: "New agent" }).click();
  await page.getByPlaceholder("claude-laptop").fill(agent);
  await page.getByRole("button", { name: "Create agent" }).click();
  await expect(page.getByRole("heading", { name: `Connect ${agent} now` })).toBeVisible();

  await open(page, `#/secrets/${project}/machines`);
  await page.getByRole("button", { name: "Add machine" }).first().click();
  const form = page.getByRole("form", { name: "Add machine" });
  await form.getByPlaceholder("release-job").fill(machine);
  await form.getByRole("combobox", { name: "Signs in as" }).click();
  await page.getByRole("option", { name: agent }).click();
  await form.getByLabel("Repository").fill("acme/shop");
  await form.getByLabel("Branch").fill("release");
  const created = page.waitForResponse(
    (r) => r.request().method() === "POST" && r.url().endsWith("/v1/workload-identities"),
  );
  await form.getByRole("button", { name: "Add machine" }).click();
  const sent = (await created).request().postDataJSON() as Record<string, unknown>;
  expect(sent).toMatchObject({
    name: machine,
    issuer_kind: "github",
    conditions: [
      { claim: "repository", pattern: "acme/shop" },
      { claim: "ref", pattern: "refs/heads/release" },
    ],
  });

  await reload(page);
  await open(page, `#/secrets/${project}/machines`);
  const row = page.getByRole("row", { name: new RegExp(machine) });
  await expect(row).toContainText(`Signs in as ${agent}`);
  await expect(row).toContainText("Repository acme/shop, Branch release");

  // Revoke sits in the row's ⋮ menu and asks first.
  await row.getByRole("button", { name: `Actions for ${machine}` }).click();
  await page.getByRole("menuitem", { name: "Revoke" }).click();
  const confirm = page.getByRole("alertdialog", { name: `Revoke ${machine}?` });
  const revoked = page.waitForResponse(
    (r) => r.request().method() === "DELETE" && /workload-identities\//.test(r.url()),
  );
  await confirm.getByRole("button", { name: "Revoke" }).click();
  expect((await revoked).status()).toBe(204);
  await reload(page);
  await open(page, `#/secrets/${project}/machines`);
  await expect(page.getByText(machine)).toHaveCount(0);
});
