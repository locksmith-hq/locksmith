#!/usr/bin/env node
// Screenshots of console pages on the sample data the console shows without an API: no Docker, no sign-in, seconds.
// For a page that needs a real server, use `scripts/e2e-dev.sh --look` (the run-e2e skill).
// Usage: scripts/shots.mjs [options] '#/settings/controls' ['#/projects' ...]      (`just shots ...`)
//   --out DIR          where the PNGs go (default target/shots)
//   --screens a,b      light, dark, phone (default: all three)
//   --do 'CODE'        Playwright steps to run on each page before its picture. Names ready in the code: page, screen,
//                      shot("name") for one more picture, say(x)
//   --plan NAME        the sample workspace's plan: Free, Team (default), Business or Enterprise
//   --guide            leave the setup guide open in the corner (hidden otherwise: it covers part of the page)
//   --root DIR         another checkout of the console, such as a worktree
// Prints one line per picture, and every page error. Exits 1 when a page threw or a step failed.
import { spawn, spawnSync } from "node:child_process";
import { mkdirSync } from "node:fs";
import { createRequire } from "node:module";
import { createServer } from "node:net";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { parseArgs } from "node:util";

const here = dirname(dirname(fileURLToPath(import.meta.url)));
const { values: opt, positionals: pages } = parseArgs({
  allowPositionals: true,
  options: {
    out: { type: "string" },
    screens: { type: "string", default: "light,dark,phone" },
    do: { type: "string", default: "" },
    plan: { type: "string", default: "Team" },
    guide: { type: "boolean", default: false },
    root: { type: "string", default: here },
  },
});
const SCREENS = {
  light: { viewport: { width: 1360, height: 850 }, colorScheme: "light" },
  dark: { viewport: { width: 1360, height: 850 }, colorScheme: "dark" },
  phone: { viewport: { width: 390, height: 844 }, colorScheme: "light", hasTouch: true, isMobile: true },
};
const screens = opt.screens.split(",");
const unknown = screens.filter((s) => !SCREENS[s]);
const PLANS = ["Free", "Team", "Business", "Enterprise"];
if (!PLANS.includes(opt.plan)) {
  console.error(`shots: unknown plan: ${opt.plan} (${PLANS.join(", ")})`);
  process.exit(2);
}
if (!pages.length || unknown.length) {
  console.error(
    unknown.length
      ? `shots: unknown screen: ${unknown.join(", ")}`
      : "usage: scripts/shots.mjs [--out DIR] [--screens light,dark,phone] [--do CODE] '#/page' ...",
  );
  process.exit(2);
}
const root = resolve(opt.root);
const out = resolve(opt.out ?? join(root, "target/shots"));
mkdirSync(out, { recursive: true });

const ready = spawnSync("bash", ["scripts/test-web.sh", "--ready"], { cwd: root, stdio: "inherit" });
if (ready.status !== 0) process.exit(1);

const { chromium } = createRequire(join(root, "tests/playwright/package.json"))("@playwright/test");
const port = await new Promise((done) => {
  const s = createServer().listen(0, "localhost", () => {
    const { port: free } = s.address();
    s.close(() => done(free));
  });
});
const env = { ...process.env };
for (const k of Object.keys(env)) if (k.startsWith("VITE_")) delete env[k]; // an API address would replace the sample data
const vite = spawn(
  process.execPath,
  [join(root, "node_modules/vite/bin/vite.js"), "--host", "localhost", "--port", String(port)],
  {
    cwd: join(root, "apps/web"),
    env,
    stdio: ["ignore", "ignore", "inherit"],
  },
);
let failed = false;
const url = `http://localhost:${port}/`;
const say = (x) => console.log(typeof x === "string" ? x : JSON.stringify(x));
try {
  for (
    let i = 0;
    !(await fetch(url).then(
      (r) => r.ok,
      () => false,
    ));
    i++
  ) {
    if (i > 120 || vite.exitCode !== null) throw new Error("the console's dev server did not start");
    await new Promise((r) => setTimeout(r, 250));
  }
  const browser = await chromium.launch();
  const steps = new (Object.getPrototypeOf(async () => {}).constructor)("page", "screen", "shot", "say", opt.do);
  const onScreen = async (screen) => {
    const context = await browser.newContext({ deviceScaleFactor: 2, ...SCREENS[screen] });
    // Onboarding.tsx: "off" for the sample workspace, whose owner the sample viewer is.
    if (!opt.guide)
      await context.addInitScript(() => localStorage.setItem("locksmith.console.onboarding", '{"Acme":"off"}'));
    await context.addInitScript((plan) => localStorage.setItem("locksmith.console.sample-plan", plan), opt.plan);
    for (const hash of pages) {
      const page = await context.newPage();
      const name = hash.replace(/^#?\/?/, "").replace(/[^a-z0-9]+/gi, "-") || "home";
      page.on("pageerror", (e) => {
        failed = true;
        say(`PAGE ERROR ${screen} ${hash}: ${e.message}`);
      });
      const shot = async (label) => {
        const path = join(out, `${label}-${screen}.png`);
        await page.waitForTimeout(500); // a dialog, tooltip or page change finishes its transition
        await page.screenshot({ path });
        say(`${path}  ${page.url().slice(url.length)}`);
      };
      try {
        await page.goto(url + (hash.startsWith("#") ? hash : `#/${hash.replace(/^\//, "")}`));
        await page.locator("main").first().waitFor({ timeout: 45_000 });
        await page.waitForLoadState("networkidle");
        await page.evaluate(() => document.fonts.ready.then(() => undefined));
        if (await page.getByText("Page not found", { exact: true }).count())
          throw new Error("the console has no such page");
        await steps(page, screen, shot, say);
        await shot(name);
      } catch (e) {
        failed = true;
        say(`FAILED ${screen} ${hash}: ${e.message.split("\n").slice(0, 4).join(" ")}`);
        await page.screenshot({ path: join(out, `${name}-${screen}-failed.png`) }).catch(() => {});
      }
      await page.close();
    }
    await context.close();
  };
  await Promise.all(screens.map(onScreen));
  await browser.close();
} catch (e) {
  failed = true;
  console.error(`shots: ${e.message}`);
} finally {
  vite.kill();
}
process.exit(failed ? 1 : 0);
