// Every email the API sends (services/control-plane/src/notify/email_catalog.json), each wording of it, opened as a
// mail client shows it: on a computer and a phone, light and dark. No stack: the emails are rendered here, and the API's own
// tests check that it sends the same HTML. A private build checks its emails here too: EMAIL_CATALOGS names its catalog
// files, separated by commas.
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { pathToFileURL } from "node:url";
import { expect, test, type Page } from "@playwright/test";
import type axe from "axe-core";
import {
  type CatalogEntry,
  type CatalogVariant,
  readCatalog,
  renderVariant,
} from "../../../../packages/emails/src/catalog.js";

const AXE = readFileSync(createRequire(import.meta.url).resolve("axe-core/axe.min.js"), "utf8");
const SCREENS = [
  { name: "computer", width: 800, height: 900 },
  { name: "phone", width: 360, height: 740 },
] as const;

async function open(page: Page, html: string) {
  await page.setContent(html, { waitUntil: "load" });
}

/** What is wider than the screen. A reader would have to scroll sideways, or not see it at all. */
const tooWide = (page: Page) =>
  page.evaluate(() => {
    const room = document.documentElement.clientWidth;
    const wide = [...document.body.querySelectorAll<HTMLElement>("*")].filter(
      (e) => e.getBoundingClientRect().right > room + 1 && getComputedStyle(e).overflow !== "hidden",
    );
    return document.documentElement.scrollWidth > room ? wide.map((e) => e.textContent?.slice(0, 60) ?? e.tagName) : [];
  });

const unreadable = async (page: Page) => {
  await page.evaluate(AXE);
  return page.evaluate(async () => {
    const run = (window as unknown as { axe: typeof axe }).axe.run;
    const { violations } = await run(document, { runOnly: ["color-contrast", "image-alt", "link-name"] });
    return violations.flatMap((v) => v.nodes.map((n) => `${v.id}: ${n.target.join(" ")} ${n.any[0]?.message ?? ""}`));
  });
};

async function check(page: Page, v: CatalogEntry["variants"][number]) {
  await open(page, await renderVariant(v));
  await expect(page.getByText(v.title, { exact: true })).toBeVisible();
  if ("code" in v && v.code)
    await expect.soft(page.getByText(v.code, { exact: true }), `${v.when}: the code`).toBeVisible();
  const broken = await page.evaluate(() => [...document.images].filter((i) => !i.naturalWidth).map((i) => i.src));
  expect.soft(broken, `${v.when}: a picture is missing`).toEqual([]);
  const links = page.getByRole("link");
  if ("html" in v) {
    // Another template: it may have more links than one, each to a real address.
    for (const href of await links.evaluateAll((all) => all.map((a) => a.getAttribute("href") ?? "")))
      expect.soft(href, `${v.when}: a link`).toMatch(/^https:\/\/[^\s⟦]+$/);
  } else if (v.href) {
    await expect.soft(links, `${v.when}: one thing to do`).toHaveCount(1);
    await expect.soft(links.first()).toHaveAttribute("href", v.href);
    await expect.soft(links.first()).toHaveText(v.action ?? "Open in Locksmith");
  } else await expect.soft(links).toHaveCount(0);
  for (const { name, ...size } of SCREENS) {
    await page.setViewportSize(size);
    for (const colorScheme of ["light", "dark"] as const) {
      await page.emulateMedia({ colorScheme });
      expect.soft(await tooWide(page), `${v.when}, ${name}: wider than the screen`).toEqual([]);
      // Colours do not depend on the width.
      if (name === "phone") expect.soft(await unreadable(page), `${v.when}, ${colorScheme}`).toEqual([]);
    }
  }
}

test.beforeEach(async ({ page }) => {
  // An email must not need the network: the font is the one thing it asks for, and a client may refuse that.
  await page.route("**/*", (r) => r.abort());
});

const catalog = readCatalog();
const more = (process.env.EMAIL_CATALOGS ?? "").split(",").filter(Boolean);
for (const e of [...catalog, ...more.flatMap((f) => readCatalog(pathToFileURL(f)))])
  test(`${e.id}: ${e.name}`, async ({ page }) => {
    for (const v of e.variants) await check(page, v);
  });

test("a very long name wraps instead of widening the email", async ({ page }) => {
  const v = catalog.find((e) => e.id === "relay.denied")!.variants[0] as CatalogVariant;
  const long = "a_very_long_name_".repeat(12);
  const title = `deploy-bot was blocked from sending ${long} to ${long}.example.test`;
  await check(page, { ...v, when: "Long", workspace: long, title, rows: [["Secret", long], ...v.rows] });
});
