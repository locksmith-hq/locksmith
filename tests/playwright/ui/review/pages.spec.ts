// Walks every page the console's own navigation leads to, on a light, a dark and a phone screen, and records each
// finding as one soft failure: a page that opens slowly, scrolls sideways, breaks an accessibility rule, logs an error or says
// "Page not found". Screenshots go to target/e2e-dev/pages/<screen>/, and one sheet per screen of 12 pages each to
// target/e2e-dev/pages/<screen>-<n>.png, so a reviewer looks at a few images instead of fifty.
import { mkdirSync, readFileSync, rmSync } from "node:fs";
import type { Page } from "@playwright/test";
import axe from "axe-core";
import { reload } from "../../fixtures/console";
import { TARGET } from "../../stacks/target";
import { expect, fill, owner, SCREENS, test } from "./review";

/** A page that is ready later than this after a click feels slow. The local stack answers in well under 0.1 s. */
const SLOW_MS = 800;
const WIDE = { width: 1440, height: 900 };
const out = new URL("../../../../target/e2e-dev/pages/", import.meta.url).pathname;
type Axe = {
  run: (d: Document, o: object) => Promise<{ violations: { id: string; nodes: { target: string[] }[] }[] }>;
};

/** Opens `hash` and returns how long its content took to show (ms), without the loading placeholder. */
function timedOpen(page: Page, hash: string): Promise<number> {
  return page.evaluate(
    (h) =>
      new Promise<number>((done) => {
        const start = performance.now();
        location.hash = h;
        const t = setInterval(() => {
          const main = document.querySelector("main");
          const took = performance.now() - start;
          const loading = !main || main.querySelector('[aria-label="Loading"]') || /^Loading/m.test(main.innerText);
          // The first moments still show the page before.
          if (took > 8000 || (took > 120 && !loading && main.innerText.length > 15)) {
            clearInterval(t);
            done(Math.round(took));
          }
        }, 20);
      }),
    hash,
  );
}

/** The links of the sidebar and of the open page's tabs. */
const links = (page: Page) =>
  page
    .locator(
      'nav[aria-label="Console"] a[href^="#/"], [data-slot="sidebar"] a[href^="#/"], main a[href^="#/"][role="tab"], main [role="tablist"] a[href^="#/"]',
    )
    .evaluateAll((all) => all.map((a) => a.getAttribute("href") ?? ""));

/** Puts up to 12 screenshots on one image. */
async function sheets(page: Page, screen: string, shots: { hash: string; file: string }[]) {
  const phone = screen === "phone";
  const sheet = await page
    .context()
    .browser()!
    .newPage({ viewport: { width: phone ? 1560 : 1800, height: 900 } });
  for (let i = 0; i * 12 < shots.length; i++) {
    const cells = shots.slice(i * 12, i * 12 + 12).map(({ hash, file }) => {
      const data = readFileSync(file).toString("base64");
      return `<figure><figcaption>${hash}</figcaption><img src="data:image/jpeg;base64,${data}"></figure>`;
    });
    await sheet.setContent(
      `<style>body{margin:8px;display:grid;grid-template-columns:repeat(${phone ? 6 : 3},1fr);gap:8px;font:14px sans-serif}
       figure{margin:0}img{width:100%;border:1px solid #888}</style>${cells.join("")}`,
    );
    await sheet.screenshot({ path: `${out}${screen}-${i + 1}.png`, fullPage: true });
  }
  await sheet.close();
}

for (const [screen, options] of Object.entries(SCREENS)) {
  test(`every page on a ${screen} screen`, async ({ browser }) => {
    const context = await browser.newContext(options);
    const page = await context.newPage();
    // Signing in and finding the links need the sidebar, which a phone hides: both happen on a wide window.
    const { viewport } = options;
    await page.setViewportSize(WIDE);
    const me = await owner(page);
    try {
      await fill(me);
      await reload(page);
      // The setup card would cover the corner of every screenshot.
      const hide = page.getByRole("checkbox", { name: "Don't show again" });
      if (!TARGET.shared) await expect(hide).toBeVisible();
      if (await hide.isVisible()) {
        await hide.click();
        await page.getByRole("button", { name: "Close Locksmith Setup for good" }).click();
      }

      const errors = new Set<string>();
      page.on("pageerror", (e) => errors.add(String(e).slice(0, 160)));
      page.on("response", (r) => {
        if (r.status() >= 400 && r.url().includes("/v1/")) errors.add(`${r.status()} ${new URL(r.url()).pathname}`);
      });
      rmSync(`${out}${screen}`, { recursive: true, force: true });
      mkdirSync(`${out}${screen}`, { recursive: true });

      const queue = ["#/home", "#/projects", "#/projects/app/settings", "#/secrets/app/secrets", "#/account"];
      const shots: { hash: string; file: string }[] = [];
      const times: { hash: string; ms: number }[] = [];
      const rules = new Map<string, string[]>();
      for (const hash of queue) {
        const ms = await timedOpen(page, hash);
        times.push({ hash, ms });
        for (const next of await links(page)) if (!queue.includes(next)) queue.push(next);
        if (viewport) await page.setViewportSize(viewport);

        await page.waitForTimeout(400); // charts and lists fill in just after the page shows
        const file = `${out}${screen}/${hash.replace(/\W+/g, "-").slice(1)}.jpg`;
        await page.screenshot({ path: file, type: "jpeg", quality: 70, animations: "disabled" });
        shots.push({ hash, file });

        const main = await page.locator("main").innerText();
        expect.soft(/Page not found/.test(main), `${hash}: the console links to a page that is not found`).toBe(false);
        const [wide, width] = await page.evaluate(() => [document.documentElement.scrollWidth, innerWidth]);
        expect.soft((wide ?? 0) <= (width ?? 0), `${hash}: scrolls sideways (${wide} px on ${width})`).toBe(true);

        await page.evaluate(axe.source);
        const found = await page.evaluate(async () => {
          const { violations } = await (window as unknown as { axe: Axe }).axe.run(document, {
            runOnly: ["wcag2a", "wcag2aa", "wcag21aa", "wcag22aa"],
          });
          return violations.map((v) => `${v.id} at ${v.nodes[0]?.target.join(" ").slice(0, 80)}`);
        });
        await page.setViewportSize(WIDE);
        for (const f of found) rules.set(f, [...(rules.get(f) ?? []), hash]);
      }
      await sheets(page, screen, shots);

      // One line per rule and per error, however many pages share it.
      for (const [rule, on] of rules)
        expect.soft(on, `accessibility: ${rule}, on ${on.length} pages, first ${on[0]}`).toEqual([]);
      for (const e of errors) expect.soft(e, `error while walking: ${e}`).toBe("");
      const slow = times.filter((t) => t.ms > SLOW_MS);
      const median = times.map((t) => t.ms).sort((a, b) => a - b)[Math.floor(times.length / 2)];
      const worst = slow.sort((a, b) => b.ms - a.ms)[0];
      expect
        .soft(
          slow.length,
          `speed: ${slow.length} of ${times.length} pages over ${SLOW_MS} ms, median ${median}, worst ${worst?.hash} ${worst?.ms}`,
        )
        .toBe(0);
    } finally {
      await me.tidy();
      await context.close();
    }
  });
}
