// The list of recordings while agents work: rows stay where they are, one that changed lights up for a moment, and new
// ones come on top, or wait while the user has scrolled down or points at the rows.
import { useLayoutEffect, useMemo, useRef, useState, type RefObject } from "react";
import { useReducedMotion } from "motion/react";
import type { Conversation } from "./recordings-conversations";
import { inOrder, isStale, ordered, type Order } from "./order";
import type { Listed } from "./recordings-table";

/** The rows in their places. `list` names what is listed: when it changes, it is ordered anew. */
export function useOrder<R extends Listed>(all: Conversation<R>[], list: string, held: boolean) {
  const [asked, setAsked] = useState(0);
  const had = useRef<Order>(undefined);
  const name = `${asked} ${list}`;
  return useMemo(() => {
    had.current = ordered(all, name, had.current, held);
    const rows = inOrder(all, had.current);
    return { rows, waiting: had.current.waiting, stale: isStale(rows), sort: () => setAsked((n) => n + 1) };
  }, [all, name, held]);
}

/** What the user can see change in a row, beside its times. */
const toldOf = (r: Listed) =>
  JSON.stringify([
    [r.title, r.commands, r.files, r.sites, r.ended, r.open, r.working],
    [r.secret_reads, r.secret_tries, r.secret_blocks, r.secret_sent_to].map((of) => of.length),
  ]);
/** A busy agent changes with every batch: its row does not blink all the time. */
const REST = 10_000;

/** Lights up the rows in `ref` that changed, and fades in the ones that came on top. */
export function useFlash<R extends Listed>(ref: RefObject<HTMLElement | null>, rows: Conversation<R>[], list: string) {
  const still = useReducedMotion();
  const had = useRef<{ list: string; told: Map<string, string> }>(undefined);
  const lit = useRef(new Map<string, number>());
  useLayoutEffect(() => {
    const before = had.current?.list === list ? had.current.told : undefined;
    had.current = { list, told: new Map(rows.map((r) => [r.key, toldOf(r)])) };
    if (!before || still) return;
    const known = rows.findIndex((r) => before.has(r.key));
    const drawn = new Map(
      [...(ref.current?.querySelectorAll<HTMLElement>("[data-row]") ?? [])].map((el) => [el.dataset.row!, el]),
    );
    const now = Date.now();
    for (const [i, r] of rows.entries()) {
      const el = drawn.get(r.key);
      if (!el) continue;
      if (!before.has(r.key)) {
        if (i < known) el.animate?.({ opacity: [0, 1] }, { duration: 320, easing: "ease-out" });
      } else if (before.get(r.key) !== had.current.told.get(r.key) && now - (lit.current.get(r.key) ?? 0) > REST) {
        lit.current.set(r.key, now);
        const light = "color-mix(in oklab, var(--brand) 14%, transparent)";
        el.animate?.({ backgroundColor: [light, "transparent"] }, { duration: 1100, easing: "ease-out" });
      }
    }
  }, [ref, rows, list, still]);
}
