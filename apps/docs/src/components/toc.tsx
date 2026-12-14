import { useEffect, useState } from "react";
import { ChevronDown } from "lucide-react";
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from "@locksmith-hq/ui/collapsible";

import type { Heading } from "../types";

/** On this page: the page's level-2 and level-3 headings; the one being read is marked as you scroll. */
export function Toc({ headings }: { headings: Heading[] }) {
  const shown = headings.filter((h) => h.depth <= 3);
  // The first section is current until the reader scrolls.
  const [active, setActive] = useState<string | null>(shown[0]?.id ?? null);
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

/** On this page, folded at the top of the article where the side list does not fit (below 1280px). */
export function TocInline({ headings }: { headings: Heading[] }) {
  const shown = headings.filter((h) => h.depth <= 3);
  if (shown.length < 2) return null;
  return (
    <Collapsible className="doc-toc-inline">
      <CollapsibleTrigger className="doc-toc-inline-trigger">
        On this page
        <ChevronDown aria-hidden />
      </CollapsibleTrigger>
      <CollapsibleContent>
        <nav aria-label="On this page">
          <ul>
            {shown.map((h) => (
              <li key={h.id} data-depth={h.depth}>
                <a href={`#${h.id}`}>{h.text}</a>
              </li>
            ))}
          </ul>
        </nav>
      </CollapsibleContent>
    </Collapsible>
  );
}
