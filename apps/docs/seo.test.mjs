import assert from "node:assert/strict";
import { test } from "node:test";

import { checkDescriptions, headTags } from "./build.mjs";

const ld = (head) => JSON.parse(/<script type="application\/ld\+json">(.*)<\/script>/.exec(head)[1]);

test("a page's head carries its canonical address, share tags and breadcrumb", () => {
  const head = headTags({
    title: "Install · Locksmith docs",
    description: "Install it.",
    canonical: "https://docs.example/get-started/install/",
    updated: "2026-12-01T00:00:00Z",
    crumbs: [
      { name: "Docs", url: "https://docs.example/" },
      { name: "Install", url: "https://docs.example/get-started/install/" },
    ],
  });
  assert.match(head, /<link rel="canonical" href="https:\/\/docs.example\/get-started\/install\/" \/>/);
  assert.match(head, /og:url" content="https:\/\/docs.example\/get-started\/install\/"/);
  assert.match(head, /twitter:card/);
  const [article, trail] = ld(head)["@graph"];
  assert.equal(article.dateModified, "2026-12-01T00:00:00Z");
  assert.deepEqual(
    trail.itemListElement.map((i) => i.position),
    [1, 2],
  );
});

test("a title cannot close the structured data's script element", () => {
  const head = headTags({
    title: "</script><b>",
    description: "d",
    canonical: "https://d/x/",
    crumbs: [
      { name: "Docs", url: "https://d/" },
      { name: "</script><b>", url: "https://d/x/" },
    ],
  });
  assert.equal(head.match(/<\/script>/g).length, 1);
  assert.equal(ld(head)["@graph"][0].headline, "</script><b>");
});

test("the 404 page is noindex and has no canonical address", () => {
  const head = headTags({ title: "Not found", description: "d", canonical: null, crumbs: [] });
  assert.match(head, /noindex/);
  assert.doesNotMatch(head, /canonical|ld\+json/);
});

test("a missing or repeated description is caught", () => {
  const problems = checkDescriptions([
    { file: "a.md", description: "Same." },
    { file: "b.md", description: "Same." },
    { file: "c.md", description: "" },
  ]);
  assert.deepEqual(problems, ["b.md has the same description as a.md", "c.md has no description"]);
});
