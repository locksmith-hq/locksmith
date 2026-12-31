// Temporary: opens the built page in each browser and says what it measured.
import { createServer } from "node:http";
import { readFile } from "node:fs/promises";
import { chromium, webkit } from "@playwright/test";

const root = new URL("../../apps/desktop/dist-bench/", import.meta.url);
const types = { html: "text/html", js: "text/javascript", css: "text/css" };
const server = createServer(async (q, a) => {
  const name = new URL(q.url, "http://x").pathname.slice(1) || "bench.html";
  try {
    const body = await readFile(new URL(name, root));
    a.setHeader("content-type", types[name.split(".").pop()] ?? "application/octet-stream");
    a.end(body);
  } catch {
    a.statusCode = 404;
    a.end();
  }
}).listen(4999);
const pages = ["mb=9", "mb=1", "page=list"];
for (const [name, kind] of Object.entries({ webkit, chromium })) {
  if (name !== process.argv[2] || (name === "webkit" && process.platform !== "darwin")) continue;
  const browser = await kind.launch(name === "chromium" ? { args: ["--enable-precise-memory-info"] } : {});
  for (const of of pages)
    for (const dir of of === "mb=9" ? ["old", "new", "old", "new"] : ["old", "new"]) {
      const page = await browser.newPage({ viewport: { width: 1280, height: 860 } });
      page.on("pageerror", (e) => console.log(`::error::${e.message}`));
      await page.goto(`http://localhost:4999/bench.html?dir=${dir}&${of}`);
      const got = await page.waitForFunction(() => globalThis.result, undefined, { timeout: 120_000 });
      console.log(`::notice::RESULT ${process.platform} ${name} ${JSON.stringify(await got.jsonValue())}`);
      await page.close();
    }
  await browser.close();
}
server.close();
