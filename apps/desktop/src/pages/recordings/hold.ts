import { useCallback, useLayoutEffect, useRef, useState, type RefObject } from "react";

/**
 * New things come in at the top of a page, so what the user reads further down stays where it is. Not every webview does
 * that by itself. `items` selects in `ref` what can be held on to; `ref` may be empty while the page loads.
 * It says whether the user has scrolled down, and `up` takes them back to the top.
 */
export function useHold(ref: RefObject<HTMLElement | null>, items: string): { down: boolean; up: () => void } {
  const [down, setDown] = useState(false);
  const held = useRef<{ item: Element; at: number; n: number }[]>([]);
  const stop = useRef<() => void>(undefined);
  // After every render, before the browser paints it.
  useLayoutEffect(() => {
    const main = ref.current?.closest("main");
    if (!main) return;
    const from = (item: Element) => item.getBoundingClientRect().top - main.getBoundingClientRect().top;
    const there = held.current.filter((h) => h.item.isConnected);
    if (there.length > 0) {
      const all = [...ref.current!.querySelectorAll(items)];
      // What went up in the list got something new itself, so the one after it says where the user was.
      const kept = there.find((h) => all.indexOf(h.item) >= h.n) ?? there[0]!;
      const moved = from(kept.item) - kept.at;
      if (moved) main.scrollTop += moved;
    }
    if (stop.current) return;
    const hold = () => {
      setDown(main.scrollTop > 0);
      const { top, bottom } = main.getBoundingClientRect();
      const all = main.scrollTop > 0 ? [...(ref.current?.querySelectorAll(items) ?? [])] : [];
      const first = all.findIndex((i) => i.getBoundingClientRect().bottom > top);
      held.current = [];
      for (let n = first; n >= 0 && n < all.length; n++) {
        const item = all[n]!;
        if (n > first && item.getBoundingClientRect().top >= bottom) break;
        held.current.push({ item, at: from(item), n });
      }
    };
    const { overflowAnchor } = main.style;
    main.style.overflowAnchor = "none";
    main.addEventListener("scroll", hold);
    stop.current = () => {
      main.style.overflowAnchor = overflowAnchor;
      main.removeEventListener("scroll", hold);
      stop.current = undefined;
    };
  });
  useLayoutEffect(() => () => stop.current?.(), []);
  const up = useCallback(() => {
    held.current = [];
    const main = ref.current?.closest("main");
    if (main) main.scrollTop = 0;
    setDown(false);
  }, [ref]);
  return { down, up };
}
