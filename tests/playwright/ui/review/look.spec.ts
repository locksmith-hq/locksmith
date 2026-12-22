// A one-off look at the running console without writing a script: `scripts/e2e-dev.sh --look '<code>'` runs the code as
// one test, signed in as an owner whose workspace is filled, and prints what the code hands to `say`. The same user is
// signed in next time (E2E_LOOK_AS names another one; delete target/e2e-dev/look/ to start over).
// `--explore '<code>'` adds what builds and tries a new setup: Locksmith's MCP servers, agents and fake outside services
// (explore.ts). Without code it prints every tool of the MCP servers.
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import type { Browser } from "@playwright/test";
import { open, reload } from "../../fixtures/console";
import { TARGET } from "../../stacks/target";
import { explorer, type Kit } from "./explore";
import { expect, fill, owner, SCREENS, test, type Owner } from "./review";
import { setups } from "./setups";

const dir = new URL("../../../../target/e2e-dev/look/", import.meta.url).pathname;
const as = (process.env.E2E_LOOK_AS ?? "owner").replace(/\W/g, "");
const AsyncFunction = Object.getPrototypeOf(async () => {}).constructor as new (
  ...a: string[]
) => (...a: unknown[]) => Promise<void>;

/** Run when `--explore` gets no code: the saved setups and the tools to choose from. */
const CATALOG = `
say("saved setups:"); for (const [name, s] of Object.entries(setups)) say("setups." + name + "({ … }): " + s.about);
say("hub (projects, environments, secret names):"); say(hub ? await hub.catalog() : "not served here: use at, ensure and w.call");
const w = await ensure("app", "production");
say("agent (the gateway's own tools):"); say(await as(await w.agent()).catalog());`;

/** The saved setups, each given the kit already: `await setups.project({ … })`. */
const ready = (kit: Kit) =>
  Object.fromEntries(
    Object.entries(setups).map(([name, build]) => [
      name,
      Object.assign((options?: object) => (build as (k: Kit, o?: object) => unknown)(kit, options), {
        about: build.about,
      }),
    ]),
  );

type Extra = (me: Owner) => Promise<{ kit: Kit; close: () => Promise<void> }>;

if (process.env.E2E_EXPLORE)
  test("explore", async ({ browser, gateways, upstream, mcpUpstream }) => {
    await run(browser, process.env.E2E_LOOK || CATALOG, (me) =>
      explorer(me, { gateway: gateways.a, upstream, mcpUpstream }),
    );
  });
else test("look", async ({ browser }) => run(browser, process.env.E2E_LOOK ?? ""));

async function run(browser: Browser, code: string, extra?: Extra) {
  mkdirSync(dir, { recursive: true });
  const context = await browser.newContext({
    ...SCREENS[process.env.E2E_LOOK_SCREEN ?? "light"],
    baseURL: TARGET.console,
  });
  const page = await context.newPage();
  await page.setViewportSize({ width: 1440, height: 900 });
  const saved = `${dir}${as}.json`;
  // A shared target has one owner, and each run there starts from the same state: it deletes what it made.
  const known = !TARGET.shared && existsSync(saved);
  const me = await owner(page, known ? JSON.parse(readFileSync(saved, "utf8")) : undefined);
  if (!known) {
    await fill(me);
    await reload(page);
    if (!TARGET.shared) writeFileSync(saved, JSON.stringify(me.user));
  }
  const more = await extra?.(me);
  const { viewport } = SCREENS[process.env.E2E_LOOK_SCREEN ?? "light"] ?? {};
  if (viewport) await page.setViewportSize(viewport);

  const said = new Set<string>();
  page.on("pageerror", (e) => said.add(`page error: ${String(e).slice(0, 200)}`));
  page.on("response", (r) => {
    if (r.status() >= 400) said.add(`${r.status()} ${r.request().method()} ${new URL(r.url()).pathname}`);
  });
  const say = (...all: unknown[]) =>
    console.log(all.map((x) => (typeof x === "string" ? x : JSON.stringify(x))).join(" "));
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
  const names = {
    page,
    go,
    text,
    controls,
    button,
    shot,
    say,
    expect,
    browser,
    ...more?.kit,
    ...(more ? { setups: ready(more.kit) } : {}),
  } as Record<string, unknown>;
  page.setDefaultTimeout(5000);
  try {
    await new AsyncFunction(...Object.keys(names), code)(...Object.values(names));
  } catch (e) {
    say(String(e).split("\n").slice(0, 4).join(" / "));
    await shot("error");
    throw e;
  } finally {
    for (const line of said) say(line);
    await more?.close();
    await me.tidy();
    await context.close();
  }
}
