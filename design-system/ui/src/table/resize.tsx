import * as React from "react";
import { useLabels } from "../labels";
import { fit, trade, type Shares } from "./widths.js";

const HEADS = '[data-slot="table-head"]';
/** How far an arrow key moves the edge of a column. */
const STEP = 16;
const saved = (name: string) => `ls-columns:${name}`;

/** The width of each column as the user left it, by its name. Nothing when that is not known. */
function read(name: string): Shares | null {
  try {
    const all: unknown = JSON.parse(localStorage.getItem(saved(name)) ?? "null");
    return all && typeof all === "object" && Object.values(all).every((n) => typeof n === "number" && n > 0)
      ? (all as Shares)
      : null;
  } catch {
    return null;
  }
}
function write(name: string, shares: Shares | null) {
  try {
    if (shares) localStorage.setItem(saved(name), JSON.stringify(shares));
    else localStorage.removeItem(saved(name));
  } catch {
    // Where nothing can be kept, the widths last as long as the table.
  }
}

const nameOf = (th: Element) => th.textContent!.trim();

const headsOf = (table: HTMLElement) =>
  [...table.querySelectorAll<HTMLElement>(HEADS)].filter((th) => getComputedStyle(th).display !== "none");

const EDGE = '[data-slot="table-resize"]';
/** Says how wide the column of this edge is. */
const tell = (edge: Element | null) =>
  edge?.setAttribute("aria-valuenow", `${Math.round(widthOf(edge.closest(HEADS)!))}`);
/** With its fraction: text that is a tenth of a pixel too long is cut. */
const widthOf = (th: Element) => th.getBoundingClientRect().width;

interface Columns {
  onPointerDown: (e: React.PointerEvent<HTMLElement>) => void;
  onKeyDown: (e: React.KeyboardEvent<HTMLElement>) => void;
  onDoubleClick: (e: React.MouseEvent<HTMLElement>) => void;
  onFocus: (e: React.FocusEvent<HTMLElement>) => void;
}
export const ColumnsContext = React.createContext<Columns | null>(null);

/** The widths of the columns of the table in `box`. `name` is what they are kept under; without it the columns are as wide as they need. */
export function useColumns(box: React.RefObject<HTMLElement | null>, name: string | undefined): Columns | null {
  const shares = React.useRef<Shares | null>(null);
  // The checkbox and the buttons of a row stay as wide as they were before anything was resized.
  const natural = React.useRef(new WeakMap<Element, number>());

  const place = React.useCallback(() => {
    const el = box.current?.querySelector("table");
    if (!el) return;
    const all = headsOf(el);
    const free = all.filter((th) => "resize" in th.dataset);
    for (const th of free) th.toggleAttribute("data-last", th === free.at(-1));
    if (!shares.current) {
      el.removeAttribute("data-resized");
      for (const th of all) th.style.width = "";
      return;
    }
    for (const th of all)
      if (!free.includes(th) && !natural.current.has(th) && !("resized" in el.dataset))
        natural.current.set(th, widthOf(th));
    const kept = (th: Element) => natural.current.get(th) ?? 48;
    const room = box.current!.clientWidth - all.reduce((sum, th) => (free.includes(th) ? sum : sum + kept(th)), 0);
    const widths = fit(free.map(nameOf), shares.current, room);
    for (const th of all) th.style.width = `${free.includes(th) ? widths[free.indexOf(th)] : kept(th)}px`;
    for (const th of free) tell(th.querySelector(EDGE));
    el.setAttribute("data-resized", "");
  }, [box]);

  // Before the browser paints, so a table that was resized does not show its own widths first.
  React.useLayoutEffect(() => {
    shares.current = name ? read(name) : null;
    if (name) place();
  }, [name, place]);
  // Its columns can be others after any render.
  React.useLayoutEffect(() => {
    if (name) place();
  });
  React.useEffect(() => {
    const around = box.current;
    if (!name || !around || typeof ResizeObserver === "undefined") return;
    const watch = new ResizeObserver(place);
    watch.observe(around);
    return () => watch.disconnect();
  }, [box, name, place]);

  return React.useMemo(() => {
    if (!name) return null;
    /** Moves the edge after a column. What it gains, the next one loses. */
    const from = (handle: Element) => {
      const free = headsOf(handle.closest("table")!).filter((th) => "resize" in th.dataset);
      const at = free.indexOf(handle.closest<HTMLElement>(HEADS)!);
      const names = free.map(nameOf);
      const widths = free.map(widthOf);
      return (by: number) => {
        shares.current = trade(names, widths, at, by, shares.current);
        place();
      };
    };
    return {
      onPointerDown: (e) => {
        if (e.button !== 0) return;
        // No text is selected on the way.
        e.preventDefault();
        const handle = e.currentTarget;
        const move = from(handle);
        const start = e.clientX;
        const turned = getComputedStyle(handle).direction === "rtl" ? -1 : 1;
        const on = (to: PointerEvent) => move((to.clientX - start) * turned);
        const end = () => {
          handle.removeEventListener("pointermove", on);
          handle.removeAttribute("data-active");
          write(name, shares.current);
        };
        handle.setAttribute("data-active", "");
        handle.setPointerCapture?.(e.pointerId);
        handle.addEventListener("pointermove", on);
        handle.addEventListener("lostpointercapture", end, { once: true });
      },
      onKeyDown: (e) => {
        const by = { ArrowLeft: -STEP, ArrowRight: STEP }[e.key];
        if (!by) return;
        e.preventDefault();
        from(e.currentTarget)(by);
        write(name, shares.current);
      },
      onDoubleClick: (e) => {
        shares.current = null;
        write(name, null);
        place();
        tell(e.currentTarget);
      },
      // Until then nobody asks, and a table that was not resized has the widths the browser gave it.
      onFocus: (e) => tell(e.currentTarget),
    };
  }, [name, place]);
}

/** The edge of a column that the user can move. `of` is the id of the column's name. */
export function ResizeHandle({ of }: { of: string }) {
  const id = React.useId();
  const columns = React.useContext(ColumnsContext);
  const t = useLabels();
  return (
    <span
      data-slot="table-resize"
      role="separator"
      aria-orientation="vertical"
      id={id}
      aria-label={t.resizeColumn}
      aria-labelledby={`${id} ${of}`}
      aria-valuenow={0}
      aria-valuemin={0}
      aria-valuemax={10_000}
      title={t.resizeColumnHow}
      tabIndex={0}
      onClick={(e) => e.stopPropagation()}
      {...columns}
    />
  );
}
