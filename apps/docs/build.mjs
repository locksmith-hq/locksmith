// Builds the docs site into dist/: a static site, one HTML file per page, no server.
//   1. checks the self-hosting Settings reference against the code and its generated tables (--write-settings
//      rewrites them, as `npm run gen` does);
//   2. builds the browser bundle and a prerender bundle with Vite (vite.config.ts);
//   3. renders every page under content/ to dist/<address>/index.html, plus 404.html, and a redirect at each
//      section's address that has no page of its own (/get-started/ -> the section's first page);
//   4. writes search.json, sitemap.xml, robots.txt, llms.txt, llms-full.txt, a .md copy of every page (its facts in
//      front matter) and docs-index.json, what the docs MCP server searches (lib/agents.mjs);
//   5. fails on a page in no section, a section naming a missing page, or a link to a page or anchor that does
//      not exist.
// DOCS_SITE_URL is the address the site is served at (for the sitemap and canonical links); DOCS_BASE its path.
import { mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join, relative } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

import { AGENT_RULES, agentFrontMatter, availability, latestVersion, pageParts } from "./lib/agents.mjs";
import { SETTINGS_PAGE, settingsMarkdown, settingsPage } from "./lib/settings-page.mjs";
import { isUpcoming, resolveLink, slug } from "./lib/core.mjs";
import { readPages } from "./lib/pages.mjs";
import { check } from "./settings-check.mjs";

export { settingsMarkdown, settingsPage, slug };

const here = import.meta.dirname;
const dist = join(here, "dist");
const ssrOut = join(here, ".ssr");

const escapeAttr = (s) => s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/"/g, "&quot;");
const escapeXml = (s) => s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");

/** The settings check and the generated tables. Returns false (after printing why) when the build must stop. */
function checkSettings() {
  const problems = check();
  for (const p of problems) console.error(`settings-check: ${p}`);
  if (problems.length) return false;
  const page = readFileSync(SETTINGS_PAGE, "utf8");
  const fresh = settingsPage(page);
  if (process.argv.includes("--write-settings")) {
    if (fresh !== page) writeFileSync(SETTINGS_PAGE, fresh);
  } else if (fresh !== page) {
    console.error(`docs: ${relative(process.cwd(), SETTINGS_PAGE)} is stale: run npm run gen -w @locksmith/docs`);
    return false;
  }
  return true;
}

/** Every page is in exactly one place in the navigation, and the navigation names only pages that exist. */
export function checkNav(pages, sections, order) {
  const problems = [];
  const routes = new Set(pages.map((p) => p.route));
  const seen = new Set();
  for (const r of order) {
    if (!routes.has(r)) problems.push(`nav names ${r}, which has no page under content/`);
    if (seen.has(r)) problems.push(`nav names ${r} twice`);
    seen.add(r);
  }
  for (const p of pages)
    if (p.layout !== "home" && !seen.has(p.route)) problems.push(`${p.file} is in no section of src/nav.ts`);
  if (!sections.length) problems.push("src/nav.ts has no sections");
  return problems;
}

/** Search results show a page's description: every page needs one of its own. */
export function checkDescriptions(pages) {
  const problems = [];
  const seen = new Map();
  for (const p of pages) {
    const d = p.description?.trim();
    if (!d) problems.push(`${p.file} has no description`);
    else if (seen.has(d)) problems.push(`${p.file} has the same description as ${seen.get(d)}`);
    else seen.set(d, p.file);
  }
  return problems;
}

/** Where the docs share the site's preview image (the docs have none of their own). */
export const SHARE_IMAGE = "https://www.withlocksmith.com/share.png";

/** JSON for a <script> element: `<` escaped, so no value can close the element. */
const scriptJson = (value) => JSON.stringify(value).replace(/</g, "\\u003c");

/**
 * The <head> tags of one page: description, share tags, canonical address and structured data. `canonical` null
 * (the 404 page) means noindex and no structured data. `crumbs` is the breadcrumb trail, empty on the home page.
 */
export function headTags({ title, description, canonical, updated, crumbs, markdown }) {
  const tags = [
    `<meta name="description" content="${escapeAttr(description)}" />`,
    `<meta property="og:title" content="${escapeAttr(title)}" />`,
    `<meta property="og:description" content="${escapeAttr(description)}" />`,
    `<meta property="og:type" content="${crumbs?.length ? "article" : "website"}" />`,
    `<meta property="og:site_name" content="Locksmith docs" />`,
    `<meta property="og:image" content="${SHARE_IMAGE}" />`,
    `<meta name="twitter:card" content="summary_large_image" />`,
  ];
  if (!canonical) return [...tags, `<meta name="robots" content="noindex" />`].join("\n    ");
  const data = crumbs.length
    ? [
        {
          "@type": "TechArticle",
          headline: crumbs.at(-1).name,
          description,
          url: canonical,
          ...(updated ? { dateModified: updated } : {}),
          isPartOf: { "@type": "WebSite", name: "Locksmith docs", url: crumbs[0].url },
        },
        {
          "@type": "BreadcrumbList",
          itemListElement: crumbs.map((c, i) => ({ "@type": "ListItem", position: i + 1, name: c.name, item: c.url })),
        },
      ]
    : [{ "@type": "WebSite", name: "Locksmith docs", url: canonical }];
  return [
    ...tags,
    `<meta property="og:url" content="${escapeAttr(canonical)}" />`,
    `<link rel="canonical" href="${escapeAttr(canonical)}" />`,
    ...(markdown ? [`<link rel="alternate" type="text/markdown" href="${escapeAttr(markdown)}" />`] : []),
    `<script type="application/ld+json">${scriptJson({ "@context": "https://schema.org", "@graph": data })}</script>`,
  ].join("\n    ");
}

/** Links inside the site that point at a page or an anchor that does not exist. */
export function checkLinks(rendered, base) {
  const problems = [];
  const ids = new Map(
    rendered.map(({ route, html }) => [route, new Set([...html.matchAll(/\sid="([^"]+)"/g)].map((m) => m[1]))]),
  );
  const files = new Set([
    "search.json",
    "sitemap.xml",
    "robots.txt",
    "llms.txt",
    "llms-full.txt",
    "docs-index.json",
    "favicon.svg",
  ]);
  for (const { route, html } of rendered) {
    for (const [, raw] of html.matchAll(/\shref="([^"]+)"/g)) {
      const url = raw.replace(/&amp;/g, "&");
      if (/^[a-z]+:/i.test(url) || url.startsWith("//")) continue;
      let [path, hash] = url.split("#");
      if (!path) path = route;
      else if (path.startsWith(base)) path = `/${path.slice(base.length)}`;
      else continue;
      if (path.endsWith(".md") || files.has(path.slice(1)) || path === "/mcp" || path.startsWith("/assets/")) continue;
      if (!ids.has(path)) {
        problems.push(`${route}: link to ${url}: no such page`);
        continue;
      }
      if (hash && !ids.get(path).has(decodeURIComponent(hash)))
        problems.push(`${route}: link to ${url}: no such anchor`);
    }
  }
  return problems;
}

/** The section addresses with no page of their own (`/get-started/`), each with the section's first page to go to. */
export function sectionRedirects(pages, sections) {
  const routes = new Set(pages.map((p) => p.route));
  const first = (items) => items[0]?.route;
  return sections
    .map((s) => ({ from: `/${s.id}/`, to: s.groups.map((g) => first(g.items)).find(Boolean) }))
    .filter((r) => r.to && !routes.has(r.from));
}

/** Pages that moved, from their old address to the new one: the old address keeps working as a redirect. */
export const MOVED = [
  { from: "/self-hosting/single-sign-on/", to: "/sign-in/single-sign-on/" },
  { from: "/security/sign-in-codes/", to: "/sign-in/two-factor-authentication/" },
];

/** A page that sends the browser on to `to`, a path on this site (a static host has no server-side redirects);
 * `canonical` is its full address. */
export function redirectPage(to, canonical) {
  const t = escapeAttr(to);
  return `<!doctype html>
<html lang="en">
  <head>
    <meta charset="utf-8" />
    <title>Locksmith docs</title>
    <meta name="robots" content="noindex" />
    <link rel="canonical" href="${escapeAttr(canonical)}" />
    <meta http-equiv="refresh" content="0; url=${t}" />
    <script>location.replace(${JSON.stringify(to).replace(/</g, "\\u003c")} + location.hash);</script>
  </head>
  <body>
    <p><a href="${t}">Continue to the docs</a></p>
  </body>
</html>
`;
}

/** The plain-text index the site searches in the browser (src/search-index.ts reads it). */
export function searchIndex(pages, sectionOf) {
  return pages.flatMap((p) =>
    p.sections.map((s) => ({
      r: p.route,
      a: s.id,
      t: p.title,
      h: s.heading,
      x: s.text.slice(0, 600),
      s: sectionOf(p.route),
    })),
  );
}

async function build() {
  if (!checkSettings()) process.exit(1);
  const { build: viteBuild } = await import("vite");
  const base = process.env.DOCS_BASE ?? "/";
  const site = (process.env.DOCS_SITE_URL ?? "http://localhost:4321").replace(/\/$/, "");
  process.env.NODE_ENV = "production";

  rmSync(dist, { recursive: true, force: true });
  rmSync(ssrOut, { recursive: true, force: true });
  const config = join(here, "vite.config.ts");
  await viteBuild({ configFile: config, root: here, logLevel: "warn", build: { outDir: dist, emptyOutDir: true } });
  await viteBuild({
    configFile: config,
    root: here,
    logLevel: "warn",
    build: { ssr: "src/entry-server.tsx", outDir: ssrOut, emptyOutDir: true },
  });
  const server = await import(pathToFileURL(join(ssrOut, "entry-server.js")).href);
  const { SECTIONS, readingOrder, locate } = server;

  const pages = readPages({ withDates: true });
  const problems = [...checkNav(pages, SECTIONS, readingOrder(SECTIONS)), ...checkDescriptions(pages)];

  const template = readFileSync(join(dist, "index.html"), "utf8");
  const pageUrl = (route) => `${site}${base.replace(/\/$/, "")}${route}`;
  const firstPage = (section) => section.groups.map((g) => g.items[0]?.route).find(Boolean);
  /** Home › section › page, for the search result's breadcrumb. */
  const crumbs = (page) => {
    if (page.route === "/") return [];
    const section = locate(page.route)?.section;
    return [
      { name: "Docs", url: pageUrl("/") },
      ...(section && firstPage(section) !== page.route
        ? [{ name: section.title, url: pageUrl(firstPage(section)) }]
        : []),
      { name: page.title, url: pageUrl(page.route) },
    ];
  };
  const fill = (route, rendered, page) =>
    template
      .replace("<title>Locksmith docs</title>", `<title>${escapeAttr(rendered.title)}</title>`)
      .replace(
        "<!--head-->",
        headTags({
          ...rendered,
          canonical: page && pageUrl(page.route),
          updated: page?.updated,
          crumbs: page ? crumbs(page) : [],
          markdown: page && pageUrl(mdPath(page.route)),
        }),
      )
      .replace("<!--route-->", escapeAttr(route))
      .replace("<!--app-->", rendered.html);

  const copyBody = (page) => absoluteLinks(page.body.replace(/^# .+\n+/m, ""), page.file, pageUrl);
  const version = latestVersion();
  const sectionOf = (route) => (route === "/" ? "Docs" : (locate(route)?.section.title ?? "Docs"));
  const facts = (page) => ({
    url: pageUrl(page.route),
    markdownUrl: pageUrl(mdPath(page.route)),
    section: sectionOf(page.route),
    version,
  });
  /** A page as an agent reads it: front matter, title, description, a pointer to the index, then the page. */
  const agentCopy = (page) =>
    `${agentFrontMatter(page, facts(page))}\n\n# ${page.title}\n\n${page.description}\n\n` +
    `> Every page of these docs is listed in ${pageUrl("/llms.txt")}.\n\n${copyBody(page)}`;
  const rendered = [];
  for (const page of pages) {
    const out = await server.render(page.route);
    rendered.push({ route: page.route, html: out.html });
    const file = join(dist, page.route, "index.html");
    mkdirSync(dirname(file), { recursive: true });
    writeFileSync(file, fill(page.route, out, page));
    // The page as Markdown, for agents and "View as Markdown".
    const md = join(dist, mdPath(page.route));
    mkdirSync(dirname(md), { recursive: true });
    writeFileSync(md, agentCopy(page));
  }
  writeFileSync(join(dist, "404.html"), fill("/404/", await server.render("/404/"), null));
  for (const { from, to } of [...sectionRedirects(pages, SECTIONS), ...MOVED]) {
    const file = join(dist, from, "index.html");
    mkdirSync(dirname(file), { recursive: true });
    writeFileSync(file, redirectPage(`${base.replace(/\/$/, "")}${to}`, pageUrl(to)));
  }

  problems.push(...checkLinks(rendered, base));
  if (problems.length) {
    for (const p of problems) console.error(`docs: ${p}`);
    process.exit(1);
  }

  writeFileSync(join(dist, "search.json"), JSON.stringify(searchIndex(pages, sectionOf)));
  writeFileSync(
    join(dist, "sitemap.xml"),
    `<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n${pages
      .map(
        (p) =>
          `  <url><loc>${escapeXml(pageUrl(p.route))}</loc>${p.updated ? `<lastmod>${p.updated.slice(0, 10)}</lastmod>` : ""}</url>`,
      )
      .join("\n")}\n</urlset>\n`,
  );
  writeFileSync(join(dist, "robots.txt"), `User-agent: *\nAllow: /\n\nSitemap: ${pageUrl("/sitemap.xml")}\n`);
  const order = readingOrder(SECTIONS);
  const ordered = [pages.find((p) => p.route === "/"), ...order.map((r) => pages.find((p) => p.route === r))].filter(
    Boolean,
  );
  const mdUrl = (p) => pageUrl(mdPath(p.route));
  writeFileSync(
    join(dist, "llms.txt"),
    [
      "# Locksmith docs",
      "",
      "> Locksmith keeps credentials away from AI coding agents: secrets management, and an agent gateway that uses a secret on the agent's behalf.",
      "",
      `These docs describe Locksmith ${version}. Each link below is the page as Markdown; its front matter gives the plans it is on (\`plans\`) and where it runs (\`runs\`).`,
      "",
      `To search and read these docs from an agent, connect the docs MCP server at ${pageUrl("/mcp")} (Streamable HTTP, no sign-in; tools docs_outline, search_docs and fetch_doc).`,
      "",
      "Rules for agents that work with Locksmith:",
      "",
      ...AGENT_RULES.map((r) => `- ${r}`),
      "",
      ...SECTIONS.flatMap((s) => [
        `## ${s.title}`,
        "",
        ...ordered
          .filter((p) => locate(p.route)?.section.id === s.id)
          .map((p) => `- [${p.title}](${mdUrl(p)}): ${p.description}`),
        "",
      ]),
      "## Optional",
      "",
      `- [All pages in one file](${pageUrl("/llms-full.txt")}): every page above, in reading order.`,
      `- [HTTP API reference (OpenAPI)](${OPENAPI}): every route, parameter and response of the Locksmith API.`,
      "",
    ].join("\n"),
  );
  writeFileSync(
    join(dist, "llms-full.txt"),
    ordered.map((p) => `${agentFrontMatter(p, facts(p))}\n\n# ${p.title}\n\n${copyBody(p)}`).join("\n\n"),
  );
  writeFileSync(
    join(dist, "docs-index.json"),
    JSON.stringify(
      docsIndex(ordered, { site: pageUrl("/"), version, facts, body: copyBody, sections: SECTIONS, sectionOf }),
    ),
  );
  rmSync(ssrOut, { recursive: true, force: true });
  console.log(`docs: ${pages.length} pages in ${relative(process.cwd(), dist) || "."}`);
}

/** The API's OpenAPI document, as the HTTP API page points to it. */
export const OPENAPI = "https://github.com/locksmith-hq/locksmith/blob/main/services/control-plane/openapi.json";

/**
 * docs-index.json, what the docs MCP server (worker/) searches and reads: every page in reading order with its facts,
 * split at its headings (lib/agents.mjs pageParts), plus the sections of the navigation and the rules for agents.
 */
export function docsIndex(pages, { site, version, facts, body, sections, sectionOf }) {
  return {
    site,
    version,
    rules: AGENT_RULES,
    sections: sections.map((s) => ({ id: s.id, title: s.title, blurb: s.blurb })),
    pages: pages.map((p) => {
      const f = facts(p);
      return {
        path: p.route,
        url: f.url,
        markdown_url: f.markdownUrl,
        title: p.title,
        description: p.description,
        section: sectionOf(p.route),
        ...availability(p),
        status: p.status,
        coming_in: isUpcoming(p.since, version) ? p.since : null,
        updated: p.updated ? p.updated.slice(0, 10) : null,
        parts: pageParts(body(p)),
      };
    }),
  };
}

/** Where the Markdown copy of the page at `route` is served: `/x/y/` -> `/x/y.md`, `/` -> `/index.md`. */
export const mdPath = (route) => (route === "/" ? "/index.md" : `${route.replace(/\/$/, "")}.md`);

/**
 * A page body for its Markdown copy and llms-full.txt: those are served from other folders than the source, so a
 * relative `.md` link becomes the absolute URL of the linked page's copy. `url` turns a site path into a full URL.
 * @param {string} body @param {string} file @param {(path: string) => string} url
 */
export function absoluteLinks(body, file, url) {
  let fence = false;
  return body
    .split("\n")
    .map((line) => {
      if (/^\s*(```|~~~)/.test(line)) fence = !fence;
      if (fence) return line;
      return line.replace(/(\]\()([^)\s]+)(\))/g, (all, open, href, close) => {
        const to = resolveLink(href, file);
        if (to === href || !to.startsWith("/")) return all;
        const [route, hash] = to.split("#");
        return `${open}${url(mdPath(route))}${hash ? `#${hash}` : ""}${close}`;
      });
    })
    .join("\n");
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) await build();
