// The search index (written by build.mjs as search.json) and how a query ranks it. Plain functions so the build and
// the tests share them.
import { BASE } from "./site";

/** One searchable part of a page: the page itself (`a` empty) or one of its sections. */
export interface Entry {
  /** Page address. */
  r: string;
  /** Heading anchor, or "" for the top of the page. */
  a: string;
  /** Page title. */
  t: string;
  /** Section heading. */
  h: string;
  /** Section text. */
  x: string;
  /** Top-level section of the site. */
  s: string;
}

export const searchIndexUrl = () => `${BASE}search.json`;

const words = (q: string) =>
  q
    .toLowerCase()
    .split(/[^\p{L}\p{N}_.-]+/u)
    .filter(Boolean);

/** The best matches for a query, each with a short snippet around the first match. Every word must match. */
export function rank(entries: Entry[], query: string, limit = 12): (Entry & { snippet: string })[] {
  const qs = words(query);
  if (!qs.length) return [];
  const scored: { e: Entry; score: number }[] = [];
  for (const e of entries) {
    const t = e.t.toLowerCase(),
      h = e.h.toLowerCase(),
      x = e.x.toLowerCase();
    let score = 0;
    let all = true;
    for (const q of qs) {
      let s = 0;
      if (t.includes(q)) s += e.a ? 4 : 12;
      if (h.includes(q)) s += new RegExp(`(^|\\W)${q.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}`).test(h) ? 8 : 5;
      if (x.includes(q)) s += 1;
      if (!s) {
        all = false;
        break;
      }
      score += s;
    }
    if (all) scored.push({ e, score });
  }
  scored.sort((a, b) => b.score - a.score || a.e.r.localeCompare(b.e.r));
  return scored.slice(0, limit).map(({ e }) => ({ ...e, snippet: snippet(e.x, qs[0]!) }));
}

function snippet(text: string, q: string): string {
  const at = text.toLowerCase().indexOf(q);
  if (at < 0) return text.slice(0, 110) + (text.length > 110 ? "…" : "");
  const start = Math.max(0, at - 40);
  return (start ? "…" : "") + text.slice(start, start + 120) + (start + 120 < text.length ? "…" : "");
}
