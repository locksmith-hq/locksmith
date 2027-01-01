// The docs site (apps/docs): the built static pages, served as a static host serves them. No stack, no sign-in.
import { expect, test, type Page } from "@playwright/test";

/** Fails the test on any script error or console error the page logs while it runs. */
function watchErrors(page: Page) {
  const errors: string[] = [];
  page.on("pageerror", (e) => errors.push(e.message));
  page.on("console", (m) => {
    if (m.type() === "error" && !m.text().includes("404 (Not Found)")) errors.push(m.text());
  });
  return errors;
}

test("the home page links every section and starts in the computer's theme", async ({ page }) => {
  const errors = watchErrors(page);
  await page.emulateMedia({ colorScheme: "dark" });
  await page.goto("/");
  await expect(page.getByRole("heading", { level: 1, name: "Locksmith documentation" })).toBeVisible();
  await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
  const sections = page.getByRole("navigation", { name: "Sections" });
  for (const name of ["Get started", "Secrets", "Agent gateway", "Self-hosting", "Reference", "Security"])
    await expect(sections.getByRole("link", { name })).toBeVisible();
  expect(errors).toEqual([]);
});

test("a section's sidebar, the page's table of contents and prev / next lead through the docs", async ({ page }) => {
  const errors = watchErrors(page);
  await page.goto("/");
  await page.getByRole("navigation", { name: "Sections" }).getByRole("link", { name: "Self-hosting" }).click();
  await expect(page).toHaveURL(/\/self-hosting\/$/);
  const sidebar = page.getByRole("complementary", { name: "Pages in this section" });
  await sidebar.getByRole("link", { name: "Backup and restore" }).click();
  await expect(page).toHaveURL(/\/self-hosting\/backup\/$/);
  await expect(page.getByRole("heading", { level: 1, name: "Backup and restore" })).toBeVisible();
  await expect(sidebar.getByRole("link", { name: "Backup and restore" })).toHaveAttribute("aria-current", "page");

  const toc = page.getByRole("navigation", { name: "On this page" });
  const first = toc.getByRole("link").first();
  const anchor = (await first.getAttribute("href"))!;
  await first.click();
  await expect(page).toHaveURL(new RegExp(`${anchor}$`));
  await expect(page.locator(anchor)).toBeInViewport();

  await page.getByRole("link", { name: /Next/ }).click();
  await expect(page).toHaveURL(/\/self-hosting\/upgrade\/$/);
  await page.getByRole("link", { name: /Previous/ }).click();
  await expect(page).toHaveURL(/\/self-hosting\/backup\/$/);
  expect(errors).toEqual([]);
});

test("search finds a page from the keyboard", async ({ page }) => {
  await page.goto("/get-started/introduction/");
  // The shortcut listener attaches on hydration; the theme toggle appears at the same time.
  await expect(page.getByRole("radio", { name: "Dark" })).toBeVisible();
  await page.keyboard.press("ControlOrMeta+k");
  const dialog = page.getByRole("dialog", { name: "Search the docs" });
  await expect(dialog).toBeVisible();
  await dialog.getByPlaceholder("Search the docs").fill("reverse proxy");
  await expect(dialog.getByRole("option").first()).toContainText("Reverse proxy and TLS");
  await page.keyboard.press("Enter");
  await expect(page).toHaveURL(/\/self-hosting\/reverse-proxy\//);
  await expect(page.getByRole("heading", { level: 1, name: "Reverse proxy and TLS" })).toBeVisible();
});

test("search says when nothing matches", async ({ page }) => {
  await page.goto("/");
  await page.getByRole("button", { name: "Search the docs" }).click();
  await page.getByPlaceholder("Search the docs").fill("zzqxj");
  await expect(page.getByText("No pages match “zzqxj”.")).toBeVisible();
});

test("a code block copies its code", async ({ page, context }) => {
  await context.grantPermissions(["clipboard-read", "clipboard-write"]);
  await page.goto("/get-started/install-the-cli/");
  const block = page.locator('[data-slot="code-block"]').filter({ hasText: "smith doctor" }).first();
  await block.hover();
  await block.getByRole("button", { name: "Copy" }).click();
  await expect(block.getByRole("button", { name: "Copied" })).toBeVisible();
  expect(await page.evaluate(() => navigator.clipboard.readText())).toContain("smith doctor");
});

test("code tabs switch, and the choice is kept for the next page", async ({ page }) => {
  await page.goto("/get-started/install-the-cli/");
  const tabs = page.getByRole("tablist", { name: "Show this code for" });
  const arm = tabs.getByRole("tab", { name: "Linux (Arm)" });
  // The page is there before its script runs, and a click before that does nothing.
  await expect(async () => {
    await arm.click();
    await expect(arm).toHaveAttribute("aria-selected", "true", { timeout: 500 });
  }).toPass();
  await expect(page.getByRole("tabpanel")).toContainText("$b-aarch64-unknown-linux-gnu");
  await page.reload();
  await expect(page.getByRole("tab", { name: "Linux (Arm)" })).toHaveAttribute("aria-selected", "true");
});

test("callouts and availability are shown", async ({ page }) => {
  await page.goto("/agent-gateway/workload-identity/");
  await expect(page.getByLabel("Availability")).toContainText("beta");
  await expect(page.getByRole("note").filter({ hasText: "Note" })).toBeVisible();
  await expect(page.getByRole("complementary", { name: "Pages in this section" }).getByText("beta")).toBeVisible();
});

test("the theme toggle switches light and dark, and stays chosen", async ({ page }) => {
  await page.emulateMedia({ colorScheme: "light" });
  await page.goto("/get-started/concepts/");
  await expect(page.locator("html")).toHaveAttribute("data-theme", "light");
  await page.getByRole("radio", { name: "Dark" }).click();
  await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
  await page.goto("/security/post-quantum/");
  await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
});

test("an address with no page answers 404 with the not-found page", async ({ page }) => {
  const res = await page.goto("/no/such/page/");
  expect(res?.status()).toBe(404);
  await expect(page.getByRole("heading", { level: 1, name: "Page not found" })).toBeVisible();
  await page.getByRole("main").getByRole("link", { name: "Self-hosting" }).click();
  await expect(page).toHaveURL(/\/self-hosting\/$/);
});

test("a section's address with no page of its own goes to the section's first page", async ({ page }) => {
  await page.goto("/get-started/");
  await expect(page).toHaveURL(/\/get-started\/introduction\/$/);
  await expect(page.getByRole("heading", { level: 1 })).toBeVisible();
  await page.goto("/reference/");
  await expect(page).toHaveURL(/\/reference\/cli\/$/);
});

test("every page has a Markdown copy, and the site has a sitemap and llms.txt", async ({ page, request }) => {
  await page.goto("/self-hosting/upgrade/");
  const md = await page.getByRole("link", { name: "View as Markdown" }).getAttribute("href");
  const copy = await request.get(md!);
  expect(copy.ok()).toBe(true);
  const text = await copy.text();
  // Front matter with the page's facts for agents, then the page.
  expect(text).toMatch(
    /^---\ntitle: "Upgrade"\n[\s\S]*\nplans: \[free, team, business, enterprise\]\n[\s\S]*\n---\n\n# Upgrade\n/,
  );
  expect(await page.locator('link[rel="alternate"][type="text/markdown"]').getAttribute("href")).toContain(md!);
  const sitemap = await (await request.get("/sitemap.xml")).text();
  expect(sitemap).toContain("/self-hosting/upgrade/</loc>");
  const llms = await (await request.get("/llms.txt")).text();
  expect(llms).toContain("## Self-hosting");
  expect(llms).toContain("/self-hosting/upgrade.md");
});

test("links inside the Markdown copies reach other copies", async ({ request }) => {
  for (const copy of ["/self-hosting.md", "/get-started/introduction.md"]) {
    const text = await (await request.get(copy)).text();
    const links = [...text.matchAll(/\]\((https?:\/\/[^)\s]+\.md)(?:#[^)]*)?\)/g)].map((m) => new URL(m[1]!).pathname);
    expect(links.length, copy).toBeGreaterThan(0);
    for (const path of links) expect((await request.get(path)).ok(), `${copy} -> ${path}`).toBe(true);
  }
});

test.describe("on a phone", () => {
  test.use({ viewport: { width: 390, height: 844 }, isMobile: true, hasTouch: true });

  test("the menu opens the sections and the section's pages", async ({ page }) => {
    await page.goto("/secrets/share-links/");
    await expect(page.getByRole("complementary", { name: "Pages in this section" })).toBeHidden();
    await page.getByRole("button", { name: "Open navigation" }).click();
    const menu = page.getByRole("dialog");
    await menu.getByRole("link", { name: "Run with secrets" }).click();
    await expect(page).toHaveURL(/\/secrets\/run-with-secrets\/$/);
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
  });
});

test("Locksmith Cloud says it is not open yet and points to the waiting list", async ({ page }) => {
  const errors = watchErrors(page);
  await page.goto("/get-started/cloud-and-self-hosted/");
  await page.getByRole("link", { name: "Join the waiting list" }).click();
  await expect(page).toHaveURL(/\/get-started\/locksmith-cloud\/$/);
  const notice = page.getByRole("region", { name: "Locksmith Cloud is on its way" });
  await expect(notice).toBeVisible();
  // The e2e build has no waiting list address, so the notice shows without a form that would go nowhere.
  await expect(notice.getByText("The waiting list opens here soon.")).toBeVisible();
  await expect(notice.getByRole("textbox")).toHaveCount(0);
  await page.goto("/");
  await expect(page.getByRole("region", { name: "Locksmith Cloud is on its way" })).toBeVisible();
  expect(errors).toEqual([]);
});
