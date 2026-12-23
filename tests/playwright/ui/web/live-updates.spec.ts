import { expect, freshUser, newAgent, open, signIn, test } from "../../fixtures/console";

// What one browser changes shows in another by itself: no reload, no click, no focus.
test(
  "a change made in one browser shows in another within seconds, and an open page asks for nothing",
  { tag: "@slow" },
  async ({ page, browser }) => {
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
    // first, so wait until it has been quiet for a moment.
    await expect
      .poll(
        async () => {
          const before = asked.length;
          await new Promise((done) => setTimeout(done, 3_000));
          return asked.length - before;
        },
        { timeout: 30_000 },
      )
      .toBe(0);
    asked.length = 0;
    await new Promise((done) => setTimeout(done, 35_000));
    expect(asked).toEqual([]);
    await other.close();
  },
);
