// Walks every page the console's own navigation leads to (walk.ts), on a light, a dark and a phone screen, and records each
// finding as one soft failure. Screenshots go to target/e2e-dev/pages/<screen>/, and one sheet per screen of 12 pages each to
// target/e2e-dev/pages/<screen>-<n>.png, so a reviewer looks at a few images instead of fifty.
import { reload } from "../../fixtures/console";
import { expect, fill, owner, SCREENS, test } from "./review";
import { hideSetup, walk, WIDE } from "./walk";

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
      await hideSetup(page);
      const { findings } = await walk(page, screen, {
        start: ["#/home", "#/projects", "#/projects/app/settings", "#/secrets/app/secrets", "#/account"],
        viewport,
      });
      for (const f of findings) expect.soft(f, f).toBe("");
    } finally {
      await me.tidy();
      await context.close();
    }
  });
}
