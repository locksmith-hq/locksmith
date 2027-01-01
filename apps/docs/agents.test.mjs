import assert from "node:assert/strict";
import { test } from "node:test";

import { AGENT_RULES, agentFrontMatter, availability, latestVersion, pageParts } from "./lib/agents.mjs";
import { isUpcoming } from "./lib/core.mjs";
import { docsIndex, headTags } from "./build.mjs";

const page = (extra = {}) => ({
  route: "/a/b/",
  file: "a/b.md",
  title: "Single sign-on (SSO)",
  description: 'Sign in with your "company" identity provider.',
  plans: [],
  runs: [],
  status: null,
  since: null,
  updated: "2026-12-01T10:00:00Z",
  body: "# t\n\nIntro.\n\n## Set up\n\nRun this:\n\n```bash\nsmith sso enable\n```\n\n## Set up\n\nAgain.\n",
  ...extra,
});
const facts = { url: "https://d/a/b/", markdownUrl: "https://d/a/b.md", section: "Sign-in", version: "0.1.1" };

test("a page that names no plan or place is on every plan, everywhere", () => {
  assert.deepEqual(availability(page()), {
    plans: ["free", "team", "business", "enterprise"],
    runs: ["cloud", "self-hosted"],
  });
  assert.deepEqual(availability(page({ plans: ["enterprise"], runs: ["self-hosted"] })), {
    plans: ["enterprise"],
    runs: ["self-hosted"],
  });
});

test("the Markdown copy's front matter carries the page's facts as valid YAML strings", () => {
  const fm = agentFrontMatter(page({ plans: ["enterprise"], status: "beta" }), facts);
  assert.match(fm, /^---\n/);
  assert.match(fm, /\n---$/);
  assert.match(fm, /^description: "Sign in with your \\"company\\" identity provider\."$/m);
  assert.match(fm, /^plans: \[enterprise\]$/m);
  assert.match(fm, /^runs: \[cloud, self-hosted\]$/m);
  assert.match(fm, /^status: beta$/m);
  assert.match(fm, /^docs_version: "0\.1\.1"$/m);
  assert.match(fm, /^updated: 2026-12-01$/m);
  assert.match(fm, /^url: https:\/\/d\/a\/b\/$/m);
});

test("a page about a coming release says so until that release is out", () => {
  const waits = page({ since: "0.2.0" });
  assert.match(agentFrontMatter(waits, facts), /^coming_in: "0\.2\.0"$/m);
  assert.doesNotMatch(agentFrontMatter(waits, { ...facts, version: "0.2.0" }), /coming_in/);
  assert.doesNotMatch(agentFrontMatter(page(), facts), /coming_in/);
});

test("versions compare by number, and a pre-release counts as its release", () => {
  assert.equal(isUpcoming("0.2.0", "0.1.1"), true);
  assert.equal(isUpcoming("0.10.0", "0.9.3"), true);
  assert.equal(isUpcoming("0.2.0", "0.2.0-rc.1"), false);
  assert.equal(isUpcoming("0.2.0", "1.0.0"), false);
  assert.equal(isUpcoming(null, "0.1.1"), false);
});

test("a page splits at its headings with the site's anchors, and code blocks are kept apart", () => {
  const parts = pageParts(
    "Intro.\n\n## Set up\n\nRun this:\n\n```bash\nsmith sso enable\n```\n\n## Set up\n\nAgain.\n",
  );
  assert.deepEqual(
    parts.map((p) => p.anchor),
    ["", "set-up", "set-up-1"],
  );
  assert.equal(parts[1].heading, "Set up");
  assert.deepEqual(parts[1].code, [{ lang: "bash", code: "smith sso enable" }]);
  assert.match(parts[1].markdown, /^## Set up\n/);
  assert.equal(parts[1].text, "Run this:");
});

test("the docs index lists every page with its parts, facts and the rules", () => {
  const index = docsIndex([page({ plans: ["enterprise"] })], {
    site: "https://d/",
    version: "0.1.1",
    facts: () => facts,
    body: (p) => p.body.replace(/^# .+\n+/m, ""),
    sections: [{ id: "sign-in", title: "Sign-in", blurb: "b", groups: [] }],
    sectionOf: () => "Sign-in",
  });
  assert.deepEqual(index.rules, AGENT_RULES);
  assert.deepEqual(index.sections, [{ id: "sign-in", title: "Sign-in", blurb: "b" }]);
  const [p] = index.pages;
  assert.equal(p.markdown_url, "https://d/a/b.md");
  assert.deepEqual(p.plans, ["enterprise"]);
  assert.equal(p.updated, "2026-12-01");
  assert.equal(p.parts.length, 3);
});

test("a page's head points agents at its Markdown copy", () => {
  const head = headTags({
    title: "t",
    description: "d",
    canonical: "https://d/a/b/",
    crumbs: [{ name: "Docs", url: "https://d/" }],
    markdown: "https://d/a/b.md",
  });
  assert.match(head, /<link rel="alternate" type="text\/markdown" href="https:\/\/d\/a\/b\.md" \/>/);
});

test("the docs version is the latest release named in src/site.ts", () => {
  assert.match(latestVersion(), /^\d+\.\d+\.\d+$/);
});

test("context7.json gives Context7 the docs folder and the same rules for agents", async () => {
  const { readFile } = await import("node:fs/promises");
  const c = JSON.parse(await readFile(new URL("../../context7.json", import.meta.url), "utf8"));
  assert.deepEqual(c.folders, ["apps/docs/content"]);
  assert.deepEqual(c.rules, AGENT_RULES);
});
