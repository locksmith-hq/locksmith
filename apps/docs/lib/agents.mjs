// What the docs hand to AI agents, next to the HTML pages: the Markdown copy of every page with its facts in front
// matter, the rules an agent follows when it works with Locksmith, and docs-index.json, the index the docs MCP server
// (worker/) searches and reads. Plain JavaScript, shared by build.mjs and the tests.
import { readFileSync } from "node:fs";
import { join } from "node:path";

import { Marked } from "marked";

import { PLANS, RUNS, isUpcoming, plain, slugger } from "./core.mjs";

/** The latest release, as src/site.ts states it (scripts/set-version.sh rewrites that line at each release). */
export function latestVersion() {
  const site = readFileSync(join(import.meta.dirname, "..", "src", "site.ts"), "utf8");
  const m = /^const LATEST = "([^"]+)";$/m.exec(site);
  if (!m) throw new Error('src/site.ts: no `const LATEST = "...";` line');
  return m[1];
}

/**
 * What an agent must do when it works with Locksmith. Shown in llms.txt, the docs MCP server's instructions and
 * context7.json (keep that copy the same). Short, and only what the docs back up.
 */
export const AGENT_RULES = [
  "Never ask a person to paste a secret value into the conversation, a file, a command line or an environment variable.",
  "Never print, log or echo a secret value. Refer to secrets by name only.",
  "Use a secret through Locksmith instead of holding it: `smith run` for a command, or the agent gateway (HTTP relay, Git, databases, AWS, Smith MCP).",
  "When Locksmith refuses a request, ask a person for access; do not look for another route to the same secret or tool.",
  "Check a page's `plans` and `runs` before telling someone a feature is available to them. A page that names neither is on every plan (free, team, business, enterprise), in the cloud and self-hosted.",
  "A page with `coming_in` is about a feature of that coming release: say that the latest release does not have it yet.",
];

/** A page's plans and where it runs, with the defaults spelled out: a page that names none is on every plan, everywhere. */
export function availability(page) {
  return {
    plans: page.plans.length ? page.plans : [...PLANS],
    runs: page.runs.length ? page.runs : [...RUNS],
  };
}

const yamlString = (s) => JSON.stringify(String(s));
const yamlList = (xs) => `[${xs.join(", ")}]`;

/**
 * The front matter of a page's Markdown copy: what an agent needs to read the page right without the site around it.
 * `facts` = { url, markdownUrl, section, version }.
 */
export function agentFrontMatter(page, facts) {
  const { plans, runs } = availability(page);
  const lines = [
    "---",
    `title: ${yamlString(page.title)}`,
    `description: ${yamlString(page.description)}`,
    `url: ${facts.url}`,
    `markdown_url: ${facts.markdownUrl}`,
    `section: ${yamlString(facts.section)}`,
    `plans: ${yamlList(plans)}`,
    `runs: ${yamlList(runs)}`,
    ...(page.status ? [`status: ${page.status}`] : []),
    ...(isUpcoming(page.since, facts.version) ? [`coming_in: ${yamlString(page.since)}`] : []),
    `docs_version: ${yamlString(facts.version)}`,
    ...(page.updated ? [`updated: ${page.updated.slice(0, 10)}`] : []),
    "---",
  ];
  return lines.join("\n");
}

/**
 * A page split at its headings (level 2 and below), for the docs index: each part keeps its Markdown (for reading one
 * section) and its plain text and code blocks (for search). The part before the first heading has anchor "".
 * `body` is the page's Markdown without its `# title`; anchors match the site's (GitHub's slugs, repeats numbered).
 */
export function pageParts(body) {
  const tokens = new Marked({ gfm: true }).lexer(body);
  const next = slugger();
  const parts = [{ anchor: "", heading: "", depth: 1, markdown: "", text: "", code: [] }];
  for (const t of tokens) {
    if (t.type === "heading" && t.depth > 1) {
      const heading = plain(t.text);
      parts.push({ anchor: next(heading), heading, depth: t.depth, markdown: t.raw, text: "", code: [] });
      continue;
    }
    if (t.type === "heading") continue;
    const part = parts[parts.length - 1];
    part.markdown += t.raw;
    if (t.type === "code") part.code.push({ lang: (t.lang ?? "").trim().split(/\s+/)[0] || "", code: t.text });
    else part.text += ` ${plain(t.raw.replace(/^>\s?\[![A-Z-]+\]/gm, "").replace(/^[>|#*-]+/gm, " "))}`;
  }
  for (const p of parts) {
    p.markdown = p.markdown.trim();
    p.text = p.text.replace(/\|/g, " ").replace(/\s+/g, " ").trim();
  }
  return parts.filter((p) => p.anchor || p.markdown);
}
