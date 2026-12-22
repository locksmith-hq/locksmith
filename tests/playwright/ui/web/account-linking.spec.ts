import { expect, freshUser, home, keycloakSignIn, open, signIn, signOut, test } from "../../fixtures/console";
import { replaceUser } from "../../fixtures/keycloak";
import { mailedSubject } from "../../fixtures/mail";

// Account linking (apps/docs/content/sign-in/account-linking.md): a second identity at the issuer with the same verified
// email opens the same account, and the person is told by email. Keycloak links its own providers into one user, so the
// second identity here is a new Keycloak user with the same address, as a Cognito pool makes one user per provider.

test("a new identity with the same verified email opens the same account and is announced", async ({ page }) => {
  const user = await freshUser("link");
  await signIn(page, user);
  await open(page, "#/account");
  const methods = page.getByTestId("sign-in-methods");
  await expect(methods.getByRole("listitem")).toHaveCount(1);
  await page.getByLabel("Name").fill("Linked Person");
  await page.getByRole("button", { name: "Save" }).click();
  await expect(page.getByText("Name saved")).toBeVisible();
  await signOut(page);

  await replaceUser(user.email, user.password, "link");
  await page.goto("/");
  const after = await keycloakSignIn(page, user);
  // Until the console is up it is still trading the sign-in for a session, and then goes to its own address.
  await expect(home(page)).toBeVisible();

  // The same account: its name, and now two ways in, this one marked.
  await open(page, "#/account");
  await expect(page.getByLabel("Name")).toHaveValue("Linked Person");
  await expect(methods.getByRole("listitem")).toHaveCount(2);
  await expect(methods.getByRole("listitem").nth(1).getByRole("img", { name: "This sign-in" })).toBeVisible();
  expect(await mailedSubject(user.email, after)).toBe("You can now sign in to Locksmith with email and password");
});
