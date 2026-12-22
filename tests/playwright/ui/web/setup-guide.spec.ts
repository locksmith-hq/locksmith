import { expect, freshUser, signIn, test } from "../../fixtures/console";

test("the setup guide leaves the dialog it opens usable", async ({ page }) => {
  await signIn(page, await freshUser("guide"));
  await page.getByRole("button", { name: "Create: Create a project" }).click();
  await page.getByRole("button", { name: "Next" }).click();
  await page.getByRole("button", { name: "New project" }).first().click();
  // Pressing the spotlit button ends the tour, so its dimmed layer is not over the dialog.
  await expect(page.locator('[data-slot="tour"]')).toHaveCount(0);
  const dialog = page.getByRole("dialog", { name: "New project" });
  await dialog.getByLabel("Name", { exact: true }).fill("from-the-guide");
  const created = page.waitForResponse((r) => r.request().method() === "POST" && r.url().endsWith("/v1/projects"));
  await dialog.getByRole("button", { name: "Create project" }).click();
  expect((await created).status()).toBe(201);
});
