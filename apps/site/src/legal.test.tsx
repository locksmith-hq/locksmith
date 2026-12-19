// @vitest-environment node
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { render } from "./entry-server";
import { FACTS, PLACEHOLDER } from "./legal/facts";
import { LEGAL_DOCS } from "./legal/docs";

// No legal page, and no security policy, goes out with a gap: an owner's answer still missing shows as
// [CAPITALS IN BRACKETS] (legal/facts.tsx), and this fails until every one is filled in.
const repo = join(import.meta.dirname, "../../..");

test.each(LEGAL_DOCS.map((d) => `/${d.id}/`))("%s has no placeholder left", async (route) => {
  const html = await render(route);
  expect(html).toMatch(/<h1[\s>]/);
  expect(html.match(PLACEHOLDER)?.[0], route).toBeUndefined();
});

test("every fact the legal pages need has an answer", () => {
  const missing = Object.entries(FACTS)
    .filter(([, v]) => !v)
    .map(([k]) => k);
  expect(missing).toEqual([]);
});

test.each(["SECURITY.md", "apps/docs/content/security/report-a-vulnerability.md"])(
  "%s has no placeholder left",
  (file) => {
    const text = readFileSync(join(repo, file), "utf8");
    expect(text.match(PLACEHOLDER)?.[0], file).toBeUndefined();
  },
);

test("the placeholder pattern catches a gap and leaves ordinary brackets alone", () => {
  expect("We are [LEGAL ENTITY NAME].").toMatch(PLACEHOLDER);
  expect("for [N] months").toMatch(PLACEHOLDER);
  expect("see [the docs](/x) and [1]").not.toMatch(PLACEHOLDER);
});
