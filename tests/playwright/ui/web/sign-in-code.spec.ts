import { createHmac } from "node:crypto";
import {
  codePage,
  expect,
  freshUser,
  home,
  keycloakSignIn,
  newWorkspace,
  open,
  signIn,
  signOut,
  stamp,
  test,
} from "../../fixtures/console";
import { mailedCode } from "../../fixtures/mail";

// Sign-in codes by email: the API mails a 6-digit code (to mailpit on the dev stack), and the console stays shut until
// it is entered. Each test signs in as a user of its own: it changes how that user signs in, and codes are limited per
// user (5 an hour), so a run never meets another run's codes or settings.

const ownSwitch = "Use two-factor authentication";

test("a user's own sign-in code: turn it on, sign in with the emailed code, turn it off", async ({ page, context }) => {
  const user = await freshUser("code");
  const me = user.email;
  await signIn(page, user);
  await open(page, "#/account");
  const own = page.getByRole("switch", { name: ownSwitch });
  await expect(own).not.toBeChecked();

  // Turning it on needs this sign-in proven first: the dialog asks for a code, then the change goes through.
  let after = Date.now() - 1000;
  await own.click();
  const dialog = page.getByRole("dialog", { name: "Check your email" });
  await expect(dialog).toBeVisible();
  await dialog.getByLabel("Code").fill(await mailedCode(me, after));
  await expect(page.getByText("2FA is on: each sign-in asks for a code")).toBeVisible();
  await expect(own).toBeChecked();

  // The next sign-in stops at the code page: no console until the code is in.
  await signOut(page);
  after = await keycloakSignIn(page, user);
  await expect(codePage(page)).toBeVisible();
  await expect(home(page)).toHaveCount(0);
  const code = await mailedCode(me, after);

  // A wrong code is refused and the page stays.
  await page.getByLabel("Code").fill(code === "000000" ? "111111" : "000000");
  await expect(page.getByRole("alert")).toBeVisible();
  await expect(codePage(page)).toBeVisible();

  // The code pasted from the email goes into the six boxes, spaces and all, and opens the console.
  await context.grantPermissions(["clipboard-read", "clipboard-write"]);
  await page.evaluate((c) => navigator.clipboard.writeText(`${c.slice(0, 3)} ${c.slice(3)}`), code);
  await page.getByLabel("Code").fill("");
  await page.getByLabel("Code").focus();
  await page.keyboard.press("ControlOrMeta+V");
  await expect(home(page)).toBeVisible();

  // This sign-in is proven, so turning it off asks for nothing.
  await open(page, "#/account");
  await expect(own).toBeChecked();
  await own.click();
  await expect(page.getByText("2FA is off")).toBeVisible();
  await expect(dialog).toHaveCount(0);
});

test("a workspace that requires a code refuses its console until the code is entered", async ({ page }) => {
  const user = await freshUser("rule");
  const me = user.email;
  const name = `Codes ${stamp}`;
  await signIn(page, user);

  await newWorkspace(page, name);

  // Requiring the code asks the owner for one first, so they cannot shut themselves out.
  await open(page, "#/settings/sign-in");
  await page.getByRole("switch", { name: "Require 2FA" }).click();
  let after = Date.now() - 1000;
  await page.getByRole("button", { name: "Save" }).click();
  const dialog = page.getByRole("dialog", { name: "Check your email" });
  await expect(dialog).toBeVisible();
  await dialog.getByLabel("Code").fill(await mailedCode(me, after));
  await expect(page.getByText("Settings saved")).toBeVisible();

  // A new sign-in opens the workspace again (the console remembers it) and stops at the code page.
  await signOut(page);
  after = await keycloakSignIn(page, user);
  await expect(codePage(page)).toBeVisible();
  await expect(home(page)).toHaveCount(0);
  await page.getByLabel("Code").fill(await mailedCode(me, after));
  await expect(home(page)).toBeVisible();
  await expect(page.getByRole("banner", { name: "Workspace" })).toContainText(name);
});

/** What an authenticator app shows for a setup key (RFC 6238), `steps` of 30 seconds from now. */
function appCode(setupKey: string, steps = 0): string {
  const bits = [...setupKey.replace(/\s/g, "")]
    .map((c) => "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".indexOf(c).toString(2).padStart(5, "0"))
    .join("");
  const key = Buffer.from((bits.match(/.{8}/g) ?? []).map((b) => Number.parseInt(b, 2)));
  const step = Buffer.alloc(8);
  step.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 30_000) + steps));
  const mac = createHmac("sha1", key).update(step).digest();
  const at = (mac[19] ?? 0) & 15;
  return String((mac.readUInt32BE(at) & 0x7fffffff) % 1_000_000).padStart(6, "0");
}

test("an authenticator app: set it up, sign in with its code and with a recovery code, remove it", async ({ page }) => {
  const user = await freshUser("app");
  await signIn(page, user);
  await open(page, "#/account");

  // Setting it up asks for a code by email first, then shows the key once.
  const after = Date.now() - 1000;
  await page.getByRole("button", { name: "Set up", exact: true }).click();
  const mailed = page.getByRole("dialog", { name: "Check your email" });
  await expect(mailed).toBeVisible();
  await mailed.getByLabel("Code").fill(await mailedCode(user.email, after));
  const setUp = page.getByRole("dialog", { name: "Set up an authenticator app" });
  await expect(setUp.getByRole("img", { name: /QR code/ })).toBeVisible();
  const setupKey = (await setUp.getByLabel("Setup key", { exact: true }).textContent()) ?? "";
  await setUp.getByLabel("Code from the app").fill(appCode(setupKey));
  const saved = page.getByRole("dialog", { name: "Save your recovery codes" });
  const listed = saved.getByRole("region", { name: "Recovery codes" }).getByRole("listitem");
  await expect(listed).toHaveCount(10);
  // Each line starts with its number, which is not part of the code.
  const recovery = (await listed.allTextContents()).map((line, i) => line.slice(String(i + 1).length).trim());
  await saved.getByLabel("I stored them somewhere safe").click();
  await saved.getByRole("button", { name: "Done" }).click();
  await expect(page.getByText("10 recovery codes left")).toBeVisible();

  // The next sign-in asks for the app's code. Each works once, so this is the one after the first.
  const enter = page.getByRole("heading", { name: "Enter your code" });
  await signOut(page);
  await keycloakSignIn(page, user);
  await expect(enter).toBeVisible();
  await page.getByLabel("Code").fill(appCode(setupKey, 1));
  await expect(home(page)).toBeVisible();

  // Without the phone, a recovery code opens it.
  await signOut(page);
  await keycloakSignIn(page, user);
  await expect(enter).toBeVisible();
  await page.getByRole("button", { name: "Use a recovery code" }).click();
  await page.getByLabel("Recovery code").fill(recovery[0] ?? "");
  await page.getByRole("button", { name: "Continue" }).click();
  await expect(home(page)).toBeVisible();
  await open(page, "#/account");
  await expect(page.getByText("9 recovery codes left")).toBeVisible();

  // That code was entered a moment ago, so removing the app asks for nothing more.
  await page.getByRole("button", { name: "Remove", exact: true }).click();
  await page
    .getByRole("alertdialog", { name: "Remove your authenticator app?" })
    .getByRole("button", { name: "Remove" })
    .click();
  await expect(page.getByRole("button", { name: "Set up", exact: true })).toBeVisible();
});
