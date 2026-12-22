// A one-off look at the running console without writing a script: `scripts/e2e-dev.sh --look '<code>'` runs the code as
// one test, signed in as an owner whose workspace is filled, and prints what the code hands to `say`. The same user is
// signed in next time (E2E_LOOK_AS names another one; delete target/e2e-dev/look/ to start over).
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { open, reload, signIn } from "../../fixtures/console";
import { DEV } from "../../stacks";
import { expect, fill, owner, SCREENS, test } from "./review";

const dir = new URL("../../../../target/e2e-dev/look/", import.meta.url).pathname;
const as = (process.env.E2E_LOOK_AS ?? "owner").replace(/\W/g, "");
const AsyncFunction = Object.getPrototypeOf(async () => {}).constructor as new (
  ...a: string[]
) => (...a: unknown[]) => Promise<void>;

test("look", async ({ browser }) => {
  test.skip(!process.env.E2E_LOOK, "nothing to look at");
  mkdirSync(dir, { recursive: true });
  const context = await browser.newContext({
    ...SCREENS[process.env.E2E_LOOK_SCREEN ?? "light"],
    baseURL: DEV.console,
  });
  const page = await context.newPage();
  await page.setViewportSize({ width: 1440, height: 900 });
  const saved = `${dir}${as}.json`;
  if (existsSync(saved))
    await signIn(page, JSON.parse(readFileSync(saved, "utf8")) as { email: string; password: string });
  else {
    const user = await owner(page);
    await fill(browser, user.org);
    await reload(page);
    writeFileSync(saved, JSON.stringify(user));
  }
  const { viewport } = SCREENS[process.env.E2E_LOOK_SCREEN ?? "light"] ?? {};
  if (viewport) await page.setViewportSize(viewport);

  const said = new Set<string>();
  page.on("pageerror", (e) => said.add(`page error: ${String(e).slice(0, 200)}`));
  page.on("response", (r) => {
    if (r.status() >= 400) said.add(`${r.status()} ${r.request().method()} ${new URL(r.url()).pathname}`);
  });
  const say = (x: unknown) => console.log(typeof x === "string" ? x : JSON.stringify(x));
  const settled = () => expect(page.locator('main [aria-label="Loading"]')).toHaveCount(0);
  const go = async (hash: string) => {
    await open(page, hash);
    await page.waitForTimeout(150); // the first moments still show the page before
    await settled();
  };
  /** The visible text of an element, on one line. */
  const text = async (at = "main") =>
    (await page.locator(at).last().innerText()).replace(/\s*\n\s*/g, " | ").slice(0, 3000);
  /** The names of what can be clicked or filled in. */
  const controls = (at = "main") =>
    page
      .locator(at)
      .last()
      .locator("button:visible, a:visible, input:visible, textarea:visible, [role=combobox]:visible")
      .evaluateAll((all) =>
        all
          .map(
            (e) =>
              `${e.tagName.toLowerCase()}:${(e.getAttribute("aria-label") || e.textContent || e.getAttribute("name") || "").trim().slice(0, 50)}`,
          )
          .join("; "),
      );
  const button = (name: string) => page.getByRole("button", { name }).first();
  const shot = async (name: string) => {
    await page.screenshot({ path: `${dir}${name}.png` });
    say(`screenshot ${dir}${name}.png`);
  };
  const names = { page, go, text, controls, button, shot, say, expect, browser };
  page.setDefaultTimeout(5000);
  try {
    await new AsyncFunction(...Object.keys(names), process.env.E2E_LOOK ?? "")(...Object.values(names));
  } catch (e) {
    say(String(e).split("\n").slice(0, 4).join(" / "));
    await shot("error");
    throw e;
  } finally {
    for (const line of said) say(line);
    await context.close();
  }
});
