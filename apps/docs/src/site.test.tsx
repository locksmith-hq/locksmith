import { renderToString } from "react-dom/server";
import { describe, expect, test } from "vitest";

import { checkLinks, checkNav, redirectPage, searchIndex, sectionRedirects } from "../build.mjs";
import { frontMatter, isUpcoming, resolveLink, routeOf, slugger } from "../lib/core.mjs";
import { readPages } from "../lib/pages.mjs";
import { App } from "./App";
import { Markdown } from "./markdown";
import { SECTIONS, locate, readingOrder } from "./nav";
import { rank, type Entry } from "./search-index";
import { LATEST_RELEASE } from "./site";

describe("addresses and links", () => {
  test("a file's address", () => {
    expect(routeOf("index.md")).toBe("/");
    expect(routeOf("self-hosting/index.md")).toBe("/self-hosting/");
    expect(routeOf("self-hosting/quick-start.md")).toBe("/self-hosting/quick-start/");
  });

  test("relative .md links become addresses, anchors kept", () => {
    expect(resolveLink("backup.md", "self-hosting/upgrade.md")).toBe("/self-hosting/backup/");
    expect(resolveLink("../secrets/share-links.md#revoke-a-link", "get-started/introduction.md")).toBe(
      "/secrets/share-links/#revoke-a-link",
    );
    expect(resolveLink("../self-hosting/index.md", "get-started/introduction.md")).toBe("/self-hosting/");
    expect(resolveLink("https://example.com/a.md", "x.md")).toBe("https://example.com/a.md");
  });

  test("repeated headings get numbered anchors, as on GitHub", () => {
    const next = slugger();
    expect([next("Setup"), next("Setup"), next("Email (optional)")]).toEqual(["setup", "setup-1", "email-optional"]);
  });

  test("front matter lists", () => {
    const { data, body } = frontMatter("---\nplans: [team, enterprise]\nstatus: beta\n---\n# T\n");
    expect(data).toEqual({ plans: ["team", "enterprise"], status: "beta" });
    expect(body).toBe("# T\n");
  });
});

describe("section addresses", () => {
  test("a section with no page of its own goes to its first page", () => {
    const redirects = sectionRedirects(readPages(), SECTIONS);
    expect(redirects).toContainEqual({ from: "/get-started/", to: "/get-started/introduction/" });
    expect(redirects.map((r: { from: string }) => r.from)).not.toContain("/self-hosting/");
    expect(redirects.map((r: { from: string }) => r.from).sort()).toEqual(
      SECTIONS.map((s) => `/${s.id}/`)
        .filter((r) => r !== "/self-hosting/")
        .sort(),
    );
  });

  test("the redirect page", () => {
    const html = redirectPage("/docs/get-started/introduction/", "https://example.com/docs/get-started/introduction/");
    expect(html).toContain('content="0; url=/docs/get-started/introduction/"');
    expect(html).toContain('<link rel="canonical" href="https://example.com/docs/get-started/introduction/" />');
    expect(html).toContain('<meta name="robots" content="noindex" />');
    expect(html).toContain('location.replace("/docs/get-started/introduction/" + location.hash)');
  });
});

describe("the content", () => {
  const pages = readPages();

  test("every page is in the navigation once, and the navigation names only real pages", () => {
    expect(checkNav(pages, SECTIONS, readingOrder())).toEqual([]);
  });

  test("a page left out of the navigation is caught", () => {
    const extra = { ...pages[1]!, route: "/orphan/", file: "orphan.md", layout: "page" };
    expect(checkNav([...pages, extra], SECTIONS, readingOrder())).toContain("orphan.md is in no section of src/nav.ts");
  });

  test("every page renders, and every link in it goes to a page and anchor that exist", () => {
    const rendered = pages.map((p) => ({
      route: p.route,
      html: renderToString(<Markdown source={p.body} file={p.file} />),
    }));
    // Each page's headings carry ids; add the page frame's own ids by rendering the anchors list.
    const withIds = rendered.map((r) => ({
      ...r,
      html:
        r.html +
        pages
          .find((p) => p.route === r.route)!
          .headings.map((h) => ` id="${h.id}"`)
          .join(""),
    }));
    expect(checkLinks(withIds, "/")).toEqual([]);
  });

  test("a broken link is caught", () => {
    const html = '<a href="/no/such/page/">x</a><a href="/a/#missing">y</a>';
    expect(checkLinks([{ route: "/a/", html }], "/")).toEqual([
      "/a/: link to /no/such/page/: no such page",
      "/a/: link to /a/#missing: no such anchor",
    ]);
  });

  test("the search index has every page and its sections", () => {
    const index = searchIndex(pages, (r: string) => locate(r)?.section.title ?? "Docs");
    for (const p of pages) expect(index.some((e: Entry) => e.r === p.route && e.a === "")).toBe(true);
    expect(index.some((e: Entry) => e.r === "/self-hosting/backup/" && e.a !== "")).toBe(true);
  });
});

describe("Markdown", () => {
  const html = (md: string) => renderToString(<Markdown source={md} file="get-started/x.md" />);

  test("a GitHub alert becomes a callout", () => {
    const out = html("> [!WARNING]\n> Back up the **data** volume.\n");
    expect(out).toContain('data-callout="warning"');
    expect(out).toContain("<strong>data</strong>");
    expect(out).toContain('role="note"');
  });

  test("an ordinary quote stays a quote", () => {
    expect(html("> just a quote\n")).toContain("<blockquote>");
  });

  test("fenced blocks with tab labels become one block with tabs", () => {
    const out = html('```sh tab="macOS"\nbrew\n```\n\n```sh tab="Linux"\napt\n```\n');
    expect(out).toContain(">macOS<");
    expect(out).toContain(">Linux<");
    expect(out.match(/role="tablist"/g)).toHaveLength(1);
  });

  test("code blocks have a copy button, also inside a list", () => {
    const out = html("1. Run it:\n\n   ```sh\nls\n   ```\n");
    expect(out).toContain('aria-label="Copy"');
  });

  test("a table is a named region; its code breaks at seams past the first column", () => {
    const out = html("| `KEY` | **Default** |\n|---|---|\n| `A_B` | `http://x:80` |\n");
    expect(out).toContain('role="region" aria-label="Table: KEY, Default"');
    expect(out).toContain("<td><code>A_B</code></td>");
    expect(out).toContain("<code>http:<wbr>/<wbr>/<wbr>x:<wbr>80</code>");
  });

  test("a heading's text is its section link", () => {
    const out = html("## Back up\n");
    expect(out).toMatch(/<h2 id="back-up"[^>]*><a href="#back-up" class="doc-heading-link">Back up<\/a><\/h2>/);
  });

  test("the title line is left out and headings get anchors", () => {
    const out = html("# Title\n\n## Back up\n");
    expect(out).not.toContain("<h1");
    expect(out).toContain('id="back-up"');
    expect(out).toContain('href="#back-up"');
  });

  test("links to other pages point at their addresses", () => {
    expect(html("[Install](install-the-cli.md#download)")).toContain('href="/get-started/install-the-cli/#download"');
  });
});

describe("search", () => {
  const entries: Entry[] = [
    { r: "/a/", a: "", t: "Backup and restore", h: "Backup and restore", x: "volumes", s: "Self-hosting" },
    { r: "/b/", a: "keys", t: "Upgrade", h: "Keys", x: "back up the keys before an upgrade", s: "Self-hosting" },
    { r: "/c/", a: "", t: "Sessions", h: "Sessions", x: "revoke", s: "Agent gateway" },
  ];

  test("a title match ranks first, every word must match", () => {
    expect(rank(entries, "backup").map((e) => e.r)).toEqual(["/a/"]);
    expect(rank(entries, "keys upgrade").map((e) => e.r)).toEqual(["/b/"]);
    expect(rank(entries, "nothing here")).toEqual([]);
    expect(rank(entries, "  ")).toEqual([]);
  });
});

describe("the page frame", () => {
  test("a page shows its title, breadcrumb, sidebar, availability and prev / next", () => {
    const out = renderToString(
      <App route="/agent-gateway/workload-identity/" source="# Workload identity\n\nBody.\n" />,
    );
    expect(out).toContain("<h1");
    expect(out).toContain('aria-label="Availability"');
    expect(out).toContain('aria-current="page"');
    expect(out).toContain('rel="prev"');
    expect(out).toContain('rel="next"');
  });

  test("a page about a coming release names it under the title", () => {
    const waits = readPages().find((p) => p.since);
    if (!waits) return;
    const out = renderToString(<App route={waits.route} source={"# T\n\nBody.\n"} />);
    expect(out.includes(`Coming in`)).toBe(isUpcoming(waits.since, LATEST_RELEASE));
  });

  test("an unknown address is the not-found page", () => {
    expect(renderToString(<App route="/404/" source={null} />)).toContain("Page not found");
  });
});
