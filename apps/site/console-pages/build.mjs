// Draws the console pages that the home page's Walkthrough shows, into public/console:
//   npm run console-pages -w @locksmith/site
// Run it when one of those console pages changes, and commit what it writes. Each page is the real console on its
// sample data, saved as plain HTML with no script, beside one stylesheet that holds only the rules the pages use.
import { execFileSync } from "node:child_process";
import { cpSync, globSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, join } from "node:path";
import { JSDOM } from "jsdom";
import postcss from "postcss";

const here = import.meta.dirname;
const root = join(here, "../../..");
const web = join(root, "apps/web");
const out = join(here, "../public/console");
const drawn = mkdtempSync(join(tmpdir(), "console-pages-"));
// No API address, so the console shows its sample data; one time zone, so the same run writes the same times.
const env = Object.fromEntries(Object.entries(process.env).filter(([k]) => !k.startsWith("VITE_")));
const run = (args, cwd) =>
  execFileSync(process.execPath, args, {
    cwd,
    stdio: "inherit",
    env: { ...env, TZ: "America/New_York", CONSOLE_PAGES_OUT: drawn },
  });

run([join(root, "node_modules/turbo/bin/turbo"), "run", "build", "--filter=@locksmith/web"], root);
run([join(root, "node_modules/vitest/vitest.mjs"), "run", "--config", join(here, "vitest.config.ts")], web);

// The sample workspace's people get the names of the site's other pictures, and its session a place in the US.
const NAMES = [
  [/Tomer Lev[iy]/g, "Emily Carter"],
  [/Tomer/g, "Emily"],
  [/tomer/g, "emily"],
  [/>TL</g, ">EC<"],
  [/Asia\/Jerusalem/g, "America/Chicago"],
  [/Tel Aviv, IL/g, "Austin, US"],
];
const pages = globSync("*.html", { cwd: drawn }).map((file) => {
  let body = readFileSync(join(drawn, file), "utf8");
  for (const [from, to] of NAMES) body = body.replace(from, to);
  const html = `<!doctype html>
<!-- Drawn by apps/site/console-pages/build.mjs. Do not edit. -->
<html lang="en" data-theme="dark">
  <head>
    <meta charset="UTF-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1.0" />
    <meta name="robots" content="noindex" />
    <title>Locksmith console: ${basename(file, ".html")}, on sample data</title>
    <link rel="stylesheet" href="console.css" />
  </head>
  <body inert>${body}</body>
</html>
`;
  return { file, html };
});

// The console's styles, less the rules that match nothing on these pages in either theme.
const docs = pages.flatMap(({ html }) =>
  ["dark", "light"].map((theme) => {
    const { document } = new JSDOM(html).window;
    document.documentElement.dataset.theme = theme;
    return document;
  }),
);
const known = new Map();
/** Whether a selector may match: states and pseudo-elements are left off, and one jsdom cannot read is kept. */
const used = (selector) => {
  const plain = selector
    .replace(/::[\w-]+(\([^)]*\))?|(?<!\\):(before|after|first-line|first-letter)\b/g, "")
    .replace(/(?<!\\):(hover|focus|focus-visible|focus-within|active|visited|target|autofill|-webkit-autofill)\b/g, "");
  if (!known.has(plain)) {
    let match = true;
    try {
      match = docs.some((d) => d.querySelector(plain.trim() || "*"));
    } catch {
      // Not a selector jsdom knows.
    }
    known.set(plain, match);
  }
  return known.get(plain);
};
const assets = join(web, "dist/assets");
const files = globSync("*.css", { cwd: assets }).sort(
  (a, b) => (b.startsWith("index-") ? 1 : 0) - (a.startsWith("index-") ? 1 : 0) || (a < b ? -1 : 1),
);
const css = postcss.parse(files.map((f) => readFileSync(join(assets, f), "utf8")).join("\n"));
css.walkComments((c) => c.remove());
css.walkRules((rule) => {
  if (/keyframes/.test(rule.parent.name ?? "") || rule.parent.type === "rule") return;
  const keep = rule.selectors.filter(used);
  if (keep.length) rule.selectors = keep;
  else rule.remove();
});
css.walkAtRules((at) => {
  if (at.nodes?.length === 0 && at.name !== "layer") at.remove();
});
const text = css.toString().replace(/url\([^)]*?([\w-]+\.woff2?)\)/g, "url(fonts/$1)");

rmSync(out, { recursive: true, force: true });
mkdirSync(join(out, "fonts"), { recursive: true });
for (const { file, html } of pages) writeFileSync(join(out, file), html);
// A picture of the page: nothing in it scrolls or answers.
writeFileSync(join(out, "console.css"), `${text}\nbody { margin: 0; }\n* { scrollbar-width: none; }\n`);
for (const font of new Set([...text.matchAll(/fonts\/([\w-]+\.woff2)\)/g)].map((m) => m[1])))
  cpSync(join(assets, font), join(out, "fonts", font));
rmSync(drawn, { recursive: true, force: true });
