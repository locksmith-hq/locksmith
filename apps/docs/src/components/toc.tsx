import { useEffect, useState } from "react";

import type { Heading } from "../types";

/** On this page: the page's level-2 and level-3 headings; the one being read is marked as you scroll. */
export function Toc({ headings }: { headings: Heading[] }) {
  const shown = headings.filter((h) => h.depth <= 3);
  const [active, setActive] = useState<string | null>(null);
  useEffect(() => {
    const targets = shown.map((h) => document.getElementById(h.id)).filter((e): e is HTMLElement => Boolean(e));
    if (!targets.length || typeof IntersectionObserver === "undefined") return;
    const visible = new Set<string>();
    const io = new IntersectionObserver(
      (entries) => {
        for (const e of entries) {
          if (e.isIntersecting) visible.add(e.target.id);
          else visible.delete(e.target.id);
        }
        const first = shown.find((h) => visible.has(h.id));
        if (first) setActive(first.id);
      },
      { rootMargin: "-80px 0px -60% 0px" },
    );
    for (const t of targets) io.observe(t);
    return () => io.disconnect();
    // The headings of a page never change while it is open.
  }, []);
  if (shown.length < 2) return <div className="doc-toc" aria-hidden />;
  return (
    <nav className="doc-toc" aria-label="On this page">
      <p className="doc-toc-title">On this page</p>
      <ul>
        {shown.map((h) => (
          <li key={h.id} data-depth={h.depth}>
            <a href={`#${h.id}`} aria-current={active === h.id ? "location" : undefined}>
              {h.text}
            </a>
          </li>
        ))}
      </ul>
    </nav>
  );
}
