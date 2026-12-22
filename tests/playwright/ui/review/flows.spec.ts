// Weak spots found by using the product, each kept as one check. A failure means the weak spot is there; when one is
// fixed for good, move its check to the suite it belongs to (ui/web, backend/gateway) so it can't come back.
// `@new-user` marks a check that needs a user of its own, which only the local cloud stack can make.
import { open, reload, signInHere } from "../../fixtures/console";
import { createUser } from "../../fixtures/keycloak";
import { test as kitTest } from "./explore";
import { expect, fill, test, value } from "./review";
import { setups } from "./setups";

test("a pasted multi-line value keeps its line breaks", async ({ page, me }) => {
  await fill(me);
  await reload(page);
  await open(page, "#/secrets/app/secrets");
  await page.getByRole("button", { name: "Add secret" }).click();
  const field = page.getByRole("dialog").getByLabel("Value", { exact: true });
  await field.fill("line-1\nline-2");
  expect((await field.inputValue()).includes("\n"), "the value field drops line breaks").toBe(true);
});

test("the setup guide leaves the dialog it opens usable", { tag: "@new-user" }, async ({ page, me: _me }) => {
  await page.getByRole("button", { name: "Create: Create a project" }).click();
  await page.getByRole("button", { name: "Next" }).click();
  await page.getByRole("button", { name: "New project" }).first().click();
  const dialog = page.getByRole("dialog", { name: "New project" });
  await dialog.getByLabel("Name", { exact: true }).fill("from-the-guide");
  const created = page.waitForResponse((r) => r.request().method() === "POST" && r.url().endsWith("/v1/projects"), {
    timeout: 5000,
  });
  created.catch(() => {});
  await dialog
    .getByRole("button", { name: "Create project" })
    .click({ timeout: 4000 })
    .catch(() => expect(false, "the tour covers the Create project button").toBe(true));
  expect((await created).status()).toBe(201);
});

kitTest("an unblocked agent works again without a new sign-in", async ({ kit }) => {
  const { env, agents, secret } = await setups.agentsOnKey(kit);
  const agent = agents[0]!;
  const send = async () =>
    (await kit.relay(agent, secret, `${kit.upstream.origin}/`).catch(() => ({ status: 0 }))).status;
  const path = `/v1/agents/${agent.id}/block`;
  expect((await env.call("PUT", path, { duration: "indefinite" })).ok(), "block").toBe(true);
  await expect.poll(send, { timeout: 20_000 }).not.toBe(200);
  expect((await env.call("DELETE", path)).ok(), "unblock").toBe(true);
  await expect.poll(send, { timeout: 20_000, message: "still refused 20 s after the unblock" }).toBe(200);
});

test("Bindings shows a new key's automatic binding without a reload", { tag: "@new-user" }, async ({ page, me }) => {
  await fill(me);
  await reload(page);
  await open(page, "#/access/bindings");
  await expect(page.locator("main")).toContainText("STRIPE_API_KEY");
  await open(page, "#/secrets/app/secrets");
  await page.getByRole("button", { name: "Add secret" }).click();
  const dialog = page.getByRole("dialog");
  await dialog.getByLabel("Name", { exact: true }).fill("GITHUB_TOKEN");
  await dialog.getByLabel("Value", { exact: true }).fill(value());
  await dialog.getByRole("button", { name: "Save secret" }).click();
  await expect(page.locator("main")).toContainText("GITHUB_TOKEN");
  await open(page, "#/access/bindings");
  await expect(page.locator("main"), "the new binding is missing until a reload").toContainText("api.github.com");
});

test(
  "a member is not offered what only an owner may do",
  { tag: "@new-user" },
  async ({ page, browser, api, me: { org } }) => {
    const email = `member-${org.slice(-8).toLowerCase()}@locksmith.test`;
    await createUser(email, "fresh-dev-only", "Member");
    // Inviting needs a signed-in user, so the call carries the token the console sends.
    const asOwner = page.waitForRequest((r) => r.url().includes("/v1/") && Boolean(r.headers().authorization));
    await open(page, "#/members");
    const { authorization = "" } = (await asOwner).headers();
    const invited = await api.post("/v1/orgs/current/invites", {
      data: { email, role: "member" },
      headers: { authorization, "x-locksmith-org": org },
    });
    expect(invited.status(), "invite").toBe(201);
    const { token } = (await invited.json()) as { token: string };
    const context = await browser.newContext();
    const member = await context.newPage();
    await member.goto(`/#/invite/${token}`);
    await signInHere(member, { email, password: "fresh-dev-only" });
    await open(member, "#/settings");
    const remove = member.getByRole("button", { name: /^Delete / });
    await expect(member.locator("main")).toContainText("Workspace name");
    expect(
      (await remove.count()) && (await remove.first().isEnabled()),
      "a member can open Delete workspace",
    ).toBeFalsy();
    await context.close();
  },
);
