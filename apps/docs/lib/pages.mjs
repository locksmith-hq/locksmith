// Every page under content/, read once: its address, front matter, title, headings and plain text. The Vite plugin
// hands the site this list (without the text), and the build uses it for search, the sitemap and llms.txt.
import { execFileSync } from "node:child_process";
import { readdirSync, readFileSync } from "node:fs";
import { join, relative } from "node:path";

import { Marked } from "marked";

import { PLANS, RUNS, frontMatter, plain, routeOf, slugger } from "./core.mjs";

export const CONTENT = join(import.meta.dirname, "..", "content");

function markdownFiles(dir) {
  return readdirSync(dir, { withFileTypes: true })
    .flatMap((e) =>
      e.isDirectory() ? markdownFiles(join(dir, e.name)) : e.name.endsWith(".md") ? [join(dir, e.name)] : [],
    )
    .sort();
}

const list = (v) => (Array.isArray(v) ? v : v ? [v] : []);

/** When git last changed the file, or null (outside a git checkout, or a file not committed yet). */
function updated(path) {
  try {
    const out = execFileSync("git", ["log", "-1", "--format=%cI", "--", path], {
      encoding: "utf8",
      stdio: ["ignore", "pipe", "ignore"],
    }).trim();
    return out || null;
  } catch {
    return null;
  }
}

/**
 * @typedef {{ depth: number, text: string, id: string }} Heading
 * @typedef {{ route: string, file: string, title: string, description: string, nav: string, plans: string[],
 *   runs: string[], status: string | null, since: string | null, layout: string, headings: Heading[], updated: string | null }} PageMeta
 * @typedef {PageMeta & { body: string, sections: { id: string, heading: string, text: string }[] }} Page
 */

/** @returns {Page[]} */
export function readPages({ withDates = false } = {}) {
  const marked = new Marked({ gfm: true });
  return markdownFiles(CONTENT).map((path) => {
    const file = relative(CONTENT, path).replace(/\\/g, "/");
    const { data, body } = frontMatter(readFileSync(path, "utf8"));
    const tokens = marked.lexer(body);
    const h1 = tokens.find((t) => t.type === "heading" && t.depth === 1);
    const title = String(data.title ?? (h1 ? plain(h1.text) : file));
    const plans = list(data.plans);
    const runs = list(data.runs);
    for (const p of plans) if (!PLANS.includes(p)) throw new Error(`${file}: unknown plan "${p}"`);
    for (const r of runs) if (!RUNS.includes(r)) throw new Error(`${file}: unknown runs "${r}"`);
    const since = data.since ? String(data.since) : null;
    if (since && !/^\d+\.\d+\.\d+$/.test(since)) throw new Error(`${file}: since must be a version such as 0.2.0`);
    if (!data.description) throw new Error(`${file}: front matter needs a description (search results and SEO)`);

    const next = slugger();
    /** @type {Heading[]} */
    const headings = [];
    /** @type {{ id: string, heading: string, text: string }[]} */
    const sections = [{ id: "", heading: title, text: "" }];
    for (const t of tokens) {
      if (t.type === "heading" && t.depth > 1) {
        const text = plain(t.text);
        const id = next(text);
        headings.push({ depth: t.depth, text, id });
        sections.push({ id, heading: text, text: "" });
      } else if (t.type !== "heading") {
        const last = sections[sections.length - 1];
        last.text += ` ${plain(t.raw.replace(/^>\s?\[![A-Z-]+\]/gm, "").replace(/^[>|#*-]+/gm, " "))}`;
      }
    }
    for (const s of sections) s.text = s.text.replace(/\|/g, " ").replace(/\s+/g, " ").trim();

    return {
      route: routeOf(file),
      file,
      title,
      description: String(data.description),
      nav: String(data.nav ?? title),
      plans,
      runs,
      status: data.status ? String(data.status) : null,
      since,
      layout: String(data.layout ?? "page"),
      headings,
      updated: withDates ? updated(path) : null,
      body,
      sections,
    };
  });
}

/** The page list the site ships with: everything but the text. */
export function pageMeta(pages) {
  return pages.map(({ body: _b, sections: _s, ...meta }) => meta);
}
