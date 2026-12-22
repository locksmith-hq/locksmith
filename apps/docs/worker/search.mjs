// Keyword search over docs-index.json for the docs MCP server: BM25 over every section of every page and every code
// block, with the page title and the section heading weighted above the text. No model and no external service, so a
// search costs a few milliseconds of CPU and nothing else (see worker/index.mjs).

const STOP = new Set(
  "a an and are as at be by can do does for from how i in into is it its me my of on or our so that the their them then there these this to use using was we what when where which who why will with you your".split(
    " ",
  ),
);

/** Lower-case words of `text`, without common words; a trailing plural `s` is dropped so "secrets" finds "secret". */
export function words(text) {
  const out = [];
  for (const raw of String(text)
    .toLowerCase()
    .split(/[^\p{L}\p{N}_]+/u)) {
    if (!raw || STOP.has(raw)) continue;
    if (raw.length < 2 && !/\d/.test(raw)) continue;
    out.push(raw.length > 3 && raw.endsWith("s") && !raw.endsWith("ss") ? raw.slice(0, -1) : raw);
  }
  return out;
}

const FIELDS = /** @type {const} */ ([
  ["title", 3],
  ["heading", 2],
  ["description", 2],
  ["body", 1],
]);

/**
 * The search units of an index: one per section of a page (`kind: "section"`) and one per code block (`kind: "code"`),
 * each with the page's facts.
 */
function units(index) {
  const out = [];
  for (const page of index.pages) {
    for (const part of page.parts) {
      const base = {
        page,
        // The page's description describes its opening part, which has no heading of its own.
        description: part.anchor ? "" : page.description,
        anchor: part.anchor,
        heading: part.heading || page.title,
        url: part.anchor ? `${page.url}#${part.anchor}` : page.url,
      };
      if (part.text) out.push({ ...base, kind: "section", body: part.text });
      for (const c of part.code) out.push({ ...base, kind: "code", body: c.code, lang: c.lang });
    }
  }
  return out;
}

/** An inverted index over `units(index)`: per unit its weighted term counts and length, and each term's unit count. */
export function buildSearch(index) {
  const all = units(index);
  const df = new Map();
  let total = 0;
  const docs = all.map((u) => {
    const tf = new Map();
    let len = 0;
    for (const [field, weight] of FIELDS) {
      const text =
        field === "title"
          ? u.page.title
          : field === "heading"
            ? u.heading
            : field === "description"
              ? u.description
              : u.body;
      for (const w of words(text)) {
        tf.set(w, (tf.get(w) ?? 0) + weight);
        len += weight;
      }
    }
    for (const w of tf.keys()) df.set(w, (df.get(w) ?? 0) + 1);
    total += len;
    return { unit: u, tf, len, lower: u.body.toLowerCase() };
  });
  return { docs, df, avg: total / Math.max(docs.length, 1) };
}

const K1 = 1.2;
const B = 0.75;
/** At most this many results from one page, so one long page does not fill the list. */
const PER_PAGE = 3;

/** Does the page match the filters? `plan`, `runs` and `section` are optional; section matches its id or title. */
function matches(page, { plan, runs, section }) {
  if (plan && !page.plans.includes(plan)) return false;
  if (runs && !page.runs.includes(runs)) return false;
  if (section) {
    const s = section.toLowerCase();
    if (page.section.toLowerCase() !== s && !page.path.startsWith(`/${s}/`)) return false;
  }
  return true;
}

/** A short piece of `text` around the first query word it contains, for a result's snippet. */
function snippet(text, terms, size = 280) {
  const lower = text.toLowerCase();
  let at = -1;
  for (const t of terms) {
    const i = lower.indexOf(t);
    if (i >= 0 && (at < 0 || i < at)) at = i;
  }
  const start = Math.max(0, at < 0 ? 0 : at - Math.floor(size / 3));
  const piece = text.slice(start, start + size).trim();
  return `${start > 0 ? "…" : ""}${piece}${start + size < text.length ? "…" : ""}`;
}

/**
 * The best units for `query`, highest score first. `filters` = { plan, runs, section, limit }. A unit that holds the
 * whole query as a phrase scores higher.
 */
export function search(engine, query, filters = {}) {
  const terms = [...new Set(words(query))];
  if (!terms.length) return [];
  const n = engine.docs.length;
  const phrase = query.trim().toLowerCase();
  const scored = [];
  for (const d of engine.docs) {
    if (!matches(d.unit.page, filters)) continue;
    let score = 0;
    for (const t of terms) {
      const f = d.tf.get(t);
      if (!f) continue;
      const df = engine.df.get(t) ?? 0;
      const idf = Math.log(1 + (n - df + 0.5) / (df + 0.5));
      score += (idf * f * (K1 + 1)) / (f + K1 * (1 - B + (B * d.len) / engine.avg));
    }
    if (!score) continue;
    if (phrase.length > 3 && d.lower.includes(phrase)) score *= 1.5;
    scored.push({ d, score });
  }
  scored.sort((a, b) => b.score - a.score);
  const limit = filters.limit ?? 5;
  const perPage = new Map();
  const out = [];
  for (const { d, score } of scored) {
    const path = d.unit.page.path;
    if ((perPage.get(path) ?? 0) >= PER_PAGE) continue;
    perPage.set(path, (perPage.get(path) ?? 0) + 1);
    out.push({ ...d.unit, score });
    if (out.length >= limit) break;
  }
  return out.map((u) => ({ ...u, snippet: u.kind === "code" ? clip(u.body, 600) : snippet(u.body, terms) }));
}

const clip = (s, n) => (s.length > n ? `${s.slice(0, n)}…` : s);
