import { readFileSync } from "node:fs";
import { join } from "node:path";
import config from "../vite.config";

// Search engines find the pages through the sitemap and show each page's own description, so both must follow the pages.
const root = join(import.meta.dirname, "..");
const SITE = "https://www.withlocksmith.com/";
const inputs = config.build!.rollupOptions!.input as string[];
const head = (file: string) => readFileSync(join(root, file), "utf8");
const meta = (html: string, attr: string) => new RegExp(`<meta\\s+${attr}\\s+content="([^"]*)"`, "s").exec(html)?.[1];

test("the sitemap lists every page the build makes, and nothing else", () => {
  const sitemap = head("public/sitemap.xml");
  const listed = [...sitemap.matchAll(/<loc>([^<]+)<\/loc>/g)].map((m) => m[1]).sort();
  const built = inputs.map((f) => SITE + f.replace(/index\.html$/, "")).sort();
  expect(listed).toEqual(built);
});

test("every page has its own description, canonical address and matching share text", () => {
  const seen = new Set<string>();
  for (const file of inputs) {
    const html = head(file);
    const description = meta(html, 'name="description"');
    expect(description, file).toBeTruthy();
    expect(seen.has(description!), `${file} repeats a description`).toBe(false);
    seen.add(description!);
    expect(meta(html, 'property="og:description"'), file).toBe(description);
    expect(html, file).toContain(`<link rel="canonical" href="${SITE}${file.replace(/index\.html$/, "")}" />`);
  }
});

test("the home page's structured data parses", () => {
  const ld = /<script type="application\/ld\+json">(.*?)<\/script>/s.exec(head("index.html"))![1];
  expect(JSON.parse(ld!)["@graph"].map((n: { "@type": string }) => n["@type"])).toEqual(["Organization", "WebSite"]);
});
