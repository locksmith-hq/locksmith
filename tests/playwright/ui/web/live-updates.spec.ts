import { expect, freshUser, newAgent, open, signIn, test } from "../../fixtures/console";

// What one browser changes shows in another by itself: no reload, no click, no focus.
test(
  "a change made in one browser shows in another within seconds, and an open page asks for nothing",
  { tag: "@slow" },
  async ({ page, browser }) => {
    // Two sign-ins and more than 40 seconds of deliberate waiting do not fit the stack's 60 seconds.
    test.setTimeout(120_000);
    const who = await freshUser("live");
    await signIn(page, who);
    const other = await browser.newContext();
    const watching = await other.newPage();
    const asked: string[] = [];
    watching.on("request", (r) => {
      const { pathname } = new URL(r.url());
      if (pathname.startsWith("/v1/")) asked.push(`${r.method()} ${pathname}`);
    });
    const stream = watching.waitForResponse((r) => r.url().endsWith("/v1/live/stream"));
    await signIn(watching, who);
    expect((await stream).status()).toBe(200);
    await open(watching, "#/access/agents");

    await newAgent(page, "watched");
    await expect(watching.getByText("watched", { exact: true }).first()).toBeVisible({ timeout: 10_000 });

    // The page left alone reads nothing: the timers this replaced asked every 15 and 30 seconds. A change's own reads come
    // first, and the page may hold one back for 6 seconds (FLOOR_MS + SPREAD_MS in live-updates.ts), so wait until it has
    // been quiet for longer than that.
    await expect
      .poll(
        async () => {
          const before = asked.length;
          await new Promise((done) => setTimeout(done, 8_000));
          return asked.length - before;
        },
        { timeout: 40_000 },
      )
      .toBe(0);
    asked.length = 0;
    await new Promise((done) => setTimeout(done, 35_000));
    expect(asked).toEqual([]);
    await other.close();
  },
);
