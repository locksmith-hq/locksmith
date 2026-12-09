// Builds the docs site: every Markdown page under content/ becomes an HTML page in dist/, styled with the design
// system's tokens. The tables of the Settings reference are generated from settings.mjs into content/ (so the page
// reads the same on GitHub): `npm run gen` rewrites them, and the build fails when they are stale or when
// settings-check.mjs finds settings.mjs out of step with the code.
import { copyFileSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join, relative } from "node:path";
import { fileURLToPath } from "node:url";

import { Marked } from "marked";

import { check } from "./settings-check.mjs";
import { groups, settings } from "./settings.mjs";

const here = import.meta.dirname;
const contentDir = join(here, "content");
const dist = join(here, "dist");

/** The pages in the side navigation, in order. Paths are relative to content/. */
const NAV = [
  ["index.md", "Overview"],
  ["self-hosting/quick-start.md", "Quick start"],
  ["self-hosting/settings.md", "Settings reference"],
  ["self-hosting/reverse-proxy.md", "Reverse proxy and TLS"],
  ["self-hosting/backup.md", "Backup and restore"],
  ["self-hosting/upgrade.md", "Upgrade"],
  ["self-hosting/troubleshooting.md", "Troubleshooting"],
];

const SETTINGS_PAGE = join(contentDir, "self-hosting/settings.md");
const START =
  "<!-- settings-reference:start (generated from apps/docs/settings.mjs: npm run gen -w @locksmith/docs) -->";
const END = "<!-- settings-reference:end -->";

/** Heading anchors as GitHub makes them, so links work on both. */
export function slug(text) {
  return text
    .toLowerCase()
    .replace(/<[^>]+>/g, "")
    .replace(/[^\p{L}\p{N}\s_-]/gu, "")
    .trim()
    .replace(/\s+/g, "-");
}

const cell = (text) => String(text).replace(/\|/g, "\\|").replace(/\n/g, " ");

/** The Settings reference page with its generated part replaced by the current tables. */
export function settingsPage(source) {
  const [start, end] = [source.indexOf(START), source.indexOf(END)];
  if (start < 0 || end < start) throw new Error(`${SETTINGS_PAGE} has lost its ${START} / ${END} markers`);
  return `${source.slice(0, start + START.length)}\n\n${settingsMarkdown()}\n\n${source.slice(end)}`;
}

/** The Settings reference tables, as Markdown. */
export function settingsMarkdown() {
  return groups
    .map((g) => {
      const rows = settings
        .filter((s) => s.group === g.id)
        .map((s) => `| \`${s.name}\`${s.secret ? " *secret*" : ""} | ${cell(s.default)} | ${cell(s.meaning)} |`);
      return [`## ${g.title}`, "", g.where, "", "| Setting | Default | Meaning |", "|---|---|---|", ...rows].join("\n");
    })
    .join("\n\n");
}

function markdownFiles(dir) {
  return readdirSync(dir, { withFileTypes: true }).flatMap((e) =>
    e.isDirectory() ? markdownFiles(join(dir, e.name)) : e.name.endsWith(".md") ? [join(dir, e.name)] : [],
  );
}

const escape = (s) => s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");

function render(file) {
  const rel = relative(contentDir, file);
  const source = readFileSync(file, "utf8");
  const marked = new Marked({
    gfm: true,
    renderer: {
      heading({ tokens, depth }) {
        const text = this.parser.parseInline(tokens);
        return `<h${depth} id="${slug(text)}">${text}</h${depth}>\n`;
      },
      link({ href, title, tokens }) {
        const text = this.parser.parseInline(tokens);
        // Pages link to each other as .md, which works on GitHub; the site serves .html.
        const target = /^[a-z]+:/i.test(href) ? href : href.replace(/\.md(#|$)/, ".html$1");
        return `<a href="${escape(target)}"${title ? ` title="${escape(title)}"` : ""}>${text}</a>`;
      },
    },
  });
  const title = source.match(/^# (.+)$/m)?.[1] ?? "Locksmith docs";
  const body = marked.parse(source);
  const up = "../".repeat(rel.split("/").length - 1);
  const nav = NAV.map(([path, label]) => {
    const href = up + path.replace(/\.md$/, ".html");
    return `<li><a href="${href}"${path === rel ? ' aria-current="page"' : ""}>${escape(label)}</a></li>`;
  }).join("\n        ");
  const html = `<!doctype html>
<html lang="en">
  <head>
    <meta charset="utf-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1" />
    <title>${escape(title)} · Locksmith docs</title>
    <link rel="stylesheet" href="${up}assets/tokens.css" />
    <link rel="stylesheet" href="${up}assets/docs.css" />
  </head>
  <body>
    <nav aria-label="Docs">
      <a class="home" href="${up}index.html">Locksmith docs</a>
      <ul>
        ${nav}
      </ul>
    </nav>
    <main>
${body}    </main>
  </body>
</html>
`;
  const out = join(dist, rel.replace(/\.md$/, ".html"));
  mkdirSync(dirname(out), { recursive: true });
  writeFileSync(out, html);
}

function build() {
  const problems = check();
  if (problems.length) {
    for (const p of problems) console.error(`settings-check: ${p}`);
    process.exit(1);
  }
  const page = readFileSync(SETTINGS_PAGE, "utf8");
  const fresh = settingsPage(page);
  if (process.argv.includes("--write-settings")) {
    if (fresh !== page) writeFileSync(SETTINGS_PAGE, fresh);
  } else if (fresh !== page) {
    console.error(`docs: ${relative(process.cwd(), SETTINGS_PAGE)} is stale: run npm run gen -w @locksmith/docs`);
    process.exit(1);
  }
  rmSync(dist, { recursive: true, force: true });
  mkdirSync(join(dist, "assets"), { recursive: true });
  copyFileSync(
    fileURLToPath(import.meta.resolve("@locksmith-hq/ui/styles/tokens.css")),
    join(dist, "assets/tokens.css"),
  );
  copyFileSync(join(here, "docs.css"), join(dist, "assets/docs.css"));
  const files = markdownFiles(contentDir);
  for (const f of files) render(f);
  console.log(`docs: ${files.length} pages in ${relative(process.cwd(), dist) || "."}`);
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) build();
