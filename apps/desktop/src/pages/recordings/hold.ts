import { useCallback, useLayoutEffect, useRef, useState, type RefObject } from "react";

/** So near the end counts as being there, in pixels. */
const NEAR = 24;

/**
 * New things come in on a page, and what the user reads stays where it is. Not every webview does that by itself. `items`
 * selects in `ref` what can be held on to; `ref` may be empty while the page loads. What scrolls is the nearest
 * `data-scrolls` around it, or the page.
 * New things come at the top, or with `end` at the bottom. Then it opens at the bottom, and stays there as it grows for
 * as long as the user is there.
 * It says whether the user has scrolled away from where new things come, and `back` takes them there.
 */
export function useHold(
  ref: RefObject<HTMLElement | null>,
  items: string,
  end = false,
): { away: boolean; back: () => void } {
  const [away, setAway] = useState(false);
  const held = useRef<{ item: Element; at: number; n: number }[]>([]);
  const stop = useRef<() => void>(undefined);
  const atEnd = useRef(true);
  const ends = useRef(end);
  ends.current = end;
  // After every render, before the browser paints it.
  useLayoutEffect(() => {
    const box = ref.current?.closest<HTMLElement>("[data-scrolls], main");
    if (!box) return;
    const toEnd = () => {
      box.scrollTop = box.scrollHeight;
    };
    const from = (item: Element) => item.getBoundingClientRect().top - box.getBoundingClientRect().top;
    const there = held.current.filter((h) => h.item.isConnected);
    if (end && atEnd.current) toEnd();
    else if (there.length > 0) {
      const all = [...ref.current!.querySelectorAll(items)];
      // What went up in the list got something new itself, so the one after it says where the user was.
      const kept = there.find((h) => all.indexOf(h.item) >= h.n) ?? there[0]!;
      const moved = from(kept.item) - kept.at;
      if (moved) box.scrollTop += moved;
    }
    if (stop.current) return;
    let was = box.scrollTop;
    const hold = () => {
      if (ends.current) {
        const near = box.scrollHeight - box.clientHeight - box.scrollTop < NEAR;
        // What grew while this was on its way did not take the user away: only scrolling up does.
        atEnd.current = near || (atEnd.current && box.scrollTop >= was);
        was = box.scrollTop;
      }
      setAway(ends.current ? !atEnd.current : box.scrollTop > 0);
      const { top, bottom } = box.getBoundingClientRect();
      const all = ends.current || box.scrollTop > 0 ? [...(ref.current?.querySelectorAll(items) ?? [])] : [];
      const first = all.findIndex((i) => i.getBoundingClientRect().bottom > top);
      held.current = [];
      for (let n = first; n >= 0 && n < all.length; n++) {
        const item = all[n]!;
        if (n > first && item.getBoundingClientRect().top >= bottom) break;
        held.current.push({ item, at: from(item), n });
      }
    };
    // Text that is unfolded is read from where it starts.
    const unfolds = (e: Event) => {
      if ((e.target as Element).closest("[aria-expanded]")) atEnd.current = false;
    };
    const grown = new ResizeObserver(() => {
      if (!ends.current) return;
      if (atEnd.current) toEnd();
      else hold();
    });
    grown.observe(box);
    grown.observe(ref.current!);
    const { overflowAnchor } = box.style;
    box.style.overflowAnchor = "none";
    box.addEventListener("scroll", hold);
    box.addEventListener("click", unfolds, true);
    stop.current = () => {
      box.style.overflowAnchor = overflowAnchor;
      grown.disconnect();
      box.removeEventListener("scroll", hold);
      box.removeEventListener("click", unfolds, true);
      stop.current = undefined;
    };
  });
  useLayoutEffect(() => () => stop.current?.(), []);
  const back = useCallback(() => {
    held.current = [];
    atEnd.current = true;
    const box = ref.current?.closest<HTMLElement>("[data-scrolls], main");
    if (box) box.scrollTop = ends.current ? box.scrollHeight : 0;
    setAway(false);
  }, [ref]);
  return { away, back };
}
