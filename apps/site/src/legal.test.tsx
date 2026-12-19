// @vitest-environment node
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { render } from "./entry-server";
import { DRAFT, FACTS, MISSING, PLACEHOLDER } from "./legal/facts";
import { LEGAL_DOCS } from "./legal/docs";
import { sectionNumber } from "./legal/types";

// No legal page goes out with an unmarked gap: an owner's answer still missing shows as [CAPITALS IN BRACKETS]
// (legal/facts.tsx), and while any is missing every page says it is a draft. Once all are given, no gap is left.
const repo = join(import.meta.dirname, "../../..");

test.each(LEGAL_DOCS.map((d) => `/${d.id}/`))("%s shows a gap only as a draft", async (route) => {
  const html = await render(route);
  expect(html).toMatch(/<h1[\s>]/);
  if (DRAFT) expect(html).toContain('class="legal-draft"');
  else {
    expect(html).not.toContain('class="legal-draft"');
    expect(html.match(PLACEHOLDER)?.[0], route).toBeUndefined();
  }
});

test("the pages are drafts exactly while a fact is missing", () => {
  const missing = Object.entries(FACTS)
    .filter(([, v]) => !v)
    .map(([k]) => k);
  expect(MISSING).toEqual(missing);
  expect(DRAFT).toBe(missing.length > 0);
});

test.each(["SECURITY.md", "apps/docs/content/security/report-a-vulnerability.md"])(
  "%s has no placeholder left",
  (file) => {
    const text = readFileSync(join(repo, file), "utf8");
    expect(text.match(PLACEHOLDER)?.[0], file).toBeUndefined();
  },
);

// Sections cited by number in the text, and the section each must be. Add a line when the text cites a new one.
const CITED: [string, number, string][] = [
  ["terms", 3, "Your content"],
  ["terms", 5, "Acceptable use"],
  ["terms", 6, "Plans, fees and payment"],
  ["terms", 13, "Confidentiality"],
  ["terms", 17, "Indemnities"],
  ["terms", 19, "Law and disputes"],
  ["terms", 20, "General"],
  ["dpa", 5, "Sub-processors"],
  ["dpa", 9, "Deletion and return"],
];

test.each(CITED)("%s section %i is %s", (id, n, title) => {
  const doc = LEGAL_DOCS.find((d) => d.id === id)!;
  const i = doc.sections.findIndex((s) => s.title === title);
  expect(sectionNumber(doc, i)).toBe(n);
});

test.each(LEGAL_DOCS.map((d) => d.id))("every section number cited on /%s/ is checked above", async (id) => {
  const text = (await render(`/${id}/`)).replace(/<[^>]+>/g, "");
  const cited = new Set<number>();
  for (const m of text.matchAll(/Sections ([^.]*?) survive/g))
    for (const n of m[1]!.match(/\d+/g) ?? []) cited.add(Number(n));
  for (const m of text.matchAll(/section (\d+)/g)) cited.add(Number(m[1]));
  const checked = CITED.filter(([d]) => d === id).map(([, n]) => n);
  for (const n of cited) expect(checked, `/${id}/ cites section ${n}`).toContain(n);
});

test("the placeholder pattern catches a gap and leaves ordinary brackets alone", () => {
  expect("We are [LEGAL ENTITY NAME].").toMatch(PLACEHOLDER);
  expect("for [N] months").toMatch(PLACEHOLDER);
  expect("see [the docs](/x) and [1]").not.toMatch(PLACEHOLDER);
});
