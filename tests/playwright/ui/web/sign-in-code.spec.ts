import {
  codePage,
  expect,
  freshUser,
  home,
  keycloakSignIn,
  open,
  signIn,
  signInAgain,
  signOut,
  stamp,
  test,
} from "../../fixtures/console";
import { mailedCode } from "../../fixtures/mail";

// Sign-in codes by email: the API mails a 6-digit code (to mailpit on the dev stack), and the console stays shut until
// it is entered. Each test signs in as a user of its own: it changes how that user signs in, and codes are limited per
// user (5 an hour), so a run never meets another run's codes or settings.

const ownSwitch = "Ask for a code by email when I sign in";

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
  await expect(page.getByText("You'll get a code by email at each sign-in")).toBeVisible();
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
  await expect(page.getByText("Sign-in code turned off")).toBeVisible();
  await expect(dialog).toHaveCount(0);
});

test("a workspace that requires a code refuses its console until the code is entered", async ({ page }) => {
  const user = await freshUser("rule");
  const me = user.email;
  const name = `Codes ${stamp}`;
  await signIn(page, user);

  await open(page, "#/welcome");
  await page.getByRole("radio", { name: "Organization" }).click();
  await page.getByLabel("Organization name").fill(name);
  await page.getByRole("button", { name: "Create workspace" }).click();
  await signInAgain(page);
  await expect(page.getByRole("banner", { name: "Workspace" })).toContainText(name);

  // Requiring the code asks the owner for one first, so they cannot shut themselves out.
  await open(page, "#/settings/sign-in");
  await page.getByRole("switch", { name: "Require a code by email" }).click();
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
