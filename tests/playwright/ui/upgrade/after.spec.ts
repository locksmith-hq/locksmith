import { expect, test } from "@playwright/test";
import { acceptInvite, freshPage, invite, open, signInHere } from "../../fixtures/selfhost";
import { load, secretValue } from "./state";

// Runs on the new release, against the install the before spec made on the previous one (scripts/upgrade-smoke.sh):
// the owner signs in again, the saved secret still opens with the same value, and invites still work.

const stamp = Date.now().toString(36);

test("after the upgrade: the owner signs in, the secret opens with its value, invites work", async ({
  page,
  browser,
}) => {
  const made = load();

  // A new browser: no session survives the restart, so the owner signs in with the password.
  await page.goto("/");
  await signInHere(page, made.owner);

  // The secret is still listed, at the version saved before the upgrade.
  await open(page, `#/secrets/${made.project}/secrets/${made.env}`);
  await expect(page.getByRole("row", { name: new RegExp(made.secret) }).getByText("v1")).toBeVisible();

  // Its value opens: a share link makes the gateway unwrap the data key with the install's keys, and the link's
  // page decrypts the value in the browser. The value is compared here, never printed.
  await page.getByRole("button", { name: `Actions for ${made.secret}` }).click();
  await page.getByRole("menuitem", { name: "Share by link" }).click();
  await page.getByRole("button", { name: "Create link" }).click();
  const link = await page.getByRole("textbox", { name: "Share link" }).inputValue();
  expect(link).toContain("#/");
  const reader = await freshPage(browser);
  await reader.goto(link);
  await reader.getByRole("button", { name: "Reveal secret" }).click();
  await reader.getByRole("button", { name: "Reveal value" }).click();
  const shown = (await reader.locator('[data-slot="secret"] > span').first().innerText()).trim();
  expect(shown === secretValue(), "the value read after the upgrade is the one saved before it").toBe(true);

  // The invite made before the upgrade still lets its user in, and a new invite does too.
  await acceptInvite(browser, made.invite, made.invitee, stamp);
  const late = `late-${stamp}@example.test`;
  await acceptInvite(browser, await invite(page, late), late, stamp);
});
