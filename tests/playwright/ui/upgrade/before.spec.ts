import { expect, test } from "@playwright/test";
import { consoleHome, invite, newProject, saveSecret, signUpHere } from "../../fixtures/selfhost";
import { save, secretValue } from "./state";

// Runs on the previous release (scripts/upgrade-smoke.sh): the setup link makes the owner, who saves a secret and
// invites a user who has not answered yet. The after spec checks all of it on the new release.

const stamp = Date.now().toString(36);

test("on the previous release: the owner saves a secret and invites a user", async ({ page }) => {
  const setup = process.env.SETUP_LINK;
  expect(setup, "SETUP_LINK: the link the server printed in its logs").toMatch(/\/#\/setup\/[\w-]+$/);
  const made = {
    owner: `owner-${stamp}@example.test`,
    project: `upgrade-${stamp}`,
    // Not a production name: sharing a production secret asks for its name to be typed first.
    env: "staging",
    secret: `UPGRADE_KEY_${stamp.toUpperCase()}`,
    invite: "",
    invitee: `early-${stamp}@example.test`,
  };

  await page.goto(setup!);
  await signUpHere(page, made.owner, stamp);
  await expect(consoleHome(page)).toBeVisible();
  await newProject(page, made.project, made.env);
  await saveSecret(page, made.project, made.env, made.secret, secretValue());
  made.invite = await invite(page, made.invitee);
  save(made);
});
