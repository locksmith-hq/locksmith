// Writes each built page's HTML into its #root (`npm run build` runs it after the browser and prerender bundles), so
// search engines and crawlers that run no JavaScript read the whole page; the browser then takes it over (pages.tsx).
import { globSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { pathToFileURL } from "node:url";

const here = import.meta.dirname;
const { render } = await import(pathToFileURL(join(here, ".ssr/entry-server.js")).href);
const EMPTY = '<div id="root"></div>';
for (const file of globSync("**/index.html", { cwd: join(here, "dist") })) {
  const out = join(here, "dist", file);
  const html = readFileSync(out, "utf8");
  if (!html.includes(EMPTY)) throw new Error(`prerender: ${file} has no empty #root`);
  const route = `/${file.replace(/index\.html$/, "")}`;
  const body = await render(route);
  // A function, so `$&` or `$$` in the page's text is not read as a replacement pattern.
  writeFileSync(
    out,
    html.replace(EMPTY, () => `<div id="root">${body}</div>`),
  );
  console.log(`prerender: ${route}`);
}
rmSync(join(here, ".ssr"), { recursive: true, force: true });
