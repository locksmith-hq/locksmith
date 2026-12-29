import { useEffect, useLayoutEffect, useRef, type RefObject } from "react";
import { animate, useReducedMotion } from "motion/react";

/** More than this at once is no news but another list. */
const MOST = 5;

/** Whether the user reads further down, where nothing should move. */
function scrolled(el: Element | null): boolean {
  for (let at = el; at; at = at.parentElement)
    if (at.scrollTop > 0 && /auto|scroll/.test(getComputedStyle(at).overflowY)) return true;
  return window.scrollY > 0;
}

/**
 * Brings in what arrives at the top of a live list, newest first: a new entry comes from behind what is above it and
 * pushes the rest down, so nothing jumps. `Timeline` does it with `newestFirst`; use this for another list.
 *
 * Entries that were there at the first render do not move, nor do older ones added at the end, a list that is replaced
 * as a whole, a list the user has scrolled down, or anything under reduced motion.
 *
 * `entries` selects them in `ref`. `of` names what the list shows: when it changes (another search), nothing is news.
 */
export function useArrivals(
  ref: RefObject<HTMLElement | null>,
  { on = true, entries = ":scope > li", of = "" }: { on?: boolean; entries?: string; of?: string } = {},
) {
  const still = useReducedMotion();
  const had = useRef<{ of: string; all: Set<Element> }>(undefined);
  const moving = useRef(new Set<{ cancel: () => void }>());
  // After every render, before the browser paints it: who draws the entries does not have to say which are new.
  useLayoutEffect(() => {
    const before = had.current;
    const now = on && ref.current ? [...ref.current.querySelectorAll<HTMLElement>(entries)] : [];
    had.current = { of, all: new Set(now) };
    const known = before?.of === of ? now.findIndex((el) => before.all.has(el)) : -1;
    if (still || known < 1 || known > MOST || scrolled(ref.current)) return;
    for (const el of now.slice(0, known)) {
      const from = -el.offsetHeight;
      // Already in the first frame, which comes before the animation's own.
      Object.assign(el.style, { marginTop: `${from}px`, opacity: "0" });
      const move = animate(el, { marginTop: [from, 0], opacity: [0, 0, 1] }, { duration: 0.32, ease: [0.2, 0, 0, 1] });
      moving.current.add(move);
      void move.then(() => {
        moving.current.delete(move);
        Object.assign(el.style, { marginTop: "", opacity: "" });
      });
    }
  });
  useEffect(() => {
    const all = moving.current;
    return () => all.forEach((move) => move.cancel());
  }, []);
}
