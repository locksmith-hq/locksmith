// Opens every page the console's own navigation leads to, for whoever is signed in, and says what is wrong with each: a
// page that opens slowly, scrolls sideways, breaks an accessibility rule, logs an error, is refused by the API or says "Page
// not found". A spec chooses who walks and which findings it accepts.
import { mkdirSync, readFileSync, rmSync } from "node:fs";
import { expect, type Page, type ViewportSize } from "@playwright/test";
import axe from "axe-core";
import { TARGET } from "../../stacks/target";

/** A page that is ready later than this after a click feels slow. The local stack answers in well under 0.1 s. */
const SLOW_MS = 800;
/** Finding the links needs the sidebar, which a phone hides. */
export const WIDE = { width: 1440, height: 900 };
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
  const phone = screen.startsWith("phone");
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

/** Puts away the setup card, which would cover the corner of every screenshot. */
export async function hideSetup(page: Page) {
  const hide = page.getByRole("checkbox", { name: "Don't show again" });
  if (!TARGET.shared) await expect(hide).toBeVisible();
  if (await hide.isVisible()) {
    await hide.click();
    await page.getByRole("button", { name: "Close Locksmith Setup for good" }).click();
  }
}

export type Walk = {
  /** Every page opened, in order. */
  pages: string[];
  /** What is wrong, one line each, however many pages share it. */
  findings: string[];
  /** The buttons that can be pressed on each page, to compare with what the user may do. */
  actions: Record<string, string[]>;
};

/**
 * Walks from `start` along every link of the sidebar and of the tabs. `name` is the folder of the screenshots; they are
 * taken at `viewport`.
 */
export async function walk(
  page: Page,
  name: string,
  { start, viewport = WIDE }: { start: string[]; viewport?: ViewportSize | null | undefined },
): Promise<Walk> {
  const findings: string[] = [];
  const actions: Walk["actions"] = {};
  const errors = new Map<string, string>();
  let open = "";
  const add = (e: string) => errors.has(e) || errors.set(e, open);
  page.on("pageerror", (e) => add(String(e).slice(0, 160)));
  page.on("response", (r) => {
    if (r.status() < 400 || !r.url().includes("/v1/")) return;
    // Ids differ from page to page: one line per route.
    const route = new URL(r.url()).pathname.replace(/\b[a-z]{2,4}_[A-Za-z0-9]{10,}/g, "{id}");
    add(`${r.status()} ${r.request().method()} ${route}`);
  });
  rmSync(`${out}${name}`, { recursive: true, force: true });
  mkdirSync(`${out}${name}`, { recursive: true });

  const queue = [...start];
  const shots: { hash: string; file: string }[] = [];
  const times: { hash: string; ms: number }[] = [];
  const rules = new Map<string, string[]>();
  for (const hash of queue) {
    open = hash;
    times.push({ hash, ms: await timedOpen(page, hash) });
    for (const next of await links(page)) if (!queue.includes(next)) queue.push(next);
    if (viewport) await page.setViewportSize(viewport);

    await page.waitForTimeout(400); // charts and lists fill in just after the page shows
    const file = `${out}${name}/${hash.replace(/\W+/g, "-").slice(1)}.jpg`;
    await page.screenshot({ path: file, type: "jpeg", quality: 70, animations: "disabled" });
    shots.push({ hash, file });

    actions[hash] = await page
      .locator("main button:enabled:visible")
      .evaluateAll((all) => [...new Set(all.map((b) => b.getAttribute("aria-label") ?? b.textContent?.trim() ?? ""))]);
    if (/Page not found/.test(await page.locator("main").innerText()))
      findings.push(`${hash}: the console links to a page that is not found`);
    const [wide, width] = await page.evaluate(() => [document.documentElement.scrollWidth, innerWidth]);
    if ((wide ?? 0) > (width ?? 0)) findings.push(`${hash}: scrolls sideways (${wide} px on ${width})`);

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
  await sheets(page, name, shots);

  for (const [rule, on] of rules) findings.push(`accessibility: ${rule}, on ${on.length} pages, first ${on[0]}`);
  for (const [e, on] of errors) findings.push(`error while walking: ${e}, first on ${on}`);
  const slow = times.filter((t) => t.ms > SLOW_MS).sort((a, b) => b.ms - a.ms);
  const median = times.map((t) => t.ms).sort((a, b) => a - b)[Math.floor(times.length / 2)];
  if (slow.length)
    findings.push(
      `speed: ${slow.length} of ${times.length} pages over ${SLOW_MS} ms, median ${median}, worst ${slow[0]?.hash} ${slow[0]?.ms}`,
    );
  return { pages: queue, findings, actions };
}
