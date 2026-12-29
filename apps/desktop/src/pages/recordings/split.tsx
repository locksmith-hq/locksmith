// The line between the list and what is open: dragged, moved with the arrow keys, and put back with a double-click. Pulled
// far to the left, the list becomes a strip of icons. The place is kept for the next time.
import { useRef, useState, type KeyboardEvent, type PointerEvent } from "react";
import { Separator } from "@locksmith-hq/ui/separator";
import { GripVertical } from "lucide-react";

const KEY = "locksmith.recordings.width";
/** In pixels. Between the strip and the least that shows a name there is nothing. */
const STRIP = 56;
const LEAST = 180;
const USUAL = 260;
const MOST = 480;
const STEP = 20;

/** The nearest width a list can have. */
const fit = (px: number) => (px < (STRIP + LEAST) / 2 ? STRIP : Math.round(Math.min(MOST, Math.max(LEAST, px))));

export function useSplit() {
  const [width, setWidth] = useState(() => fit(Number(localStorage.getItem(KEY)) || USUAL));
  const move = (px: number) => {
    const to = fit(px);
    setWidth(to);
    localStorage.setItem(KEY, String(to));
  };
  return { width, move, strip: width === STRIP };
}

export function Split({ width, move, strip }: ReturnType<typeof useSplit>) {
  const from = useRef<{ x: number; width: number }>(undefined);
  const stop = () => {
    from.current = undefined;
  };
  const keys: Record<string, number> = {
    // One press gets out of the strip and into it.
    ArrowLeft: width === LEAST ? STRIP : width - STEP,
    ArrowRight: strip ? LEAST : width + STEP,
    Home: STRIP,
    End: MOST,
    Enter: strip ? USUAL : STRIP,
  };
  return (
    <Separator
      orientation="vertical"
      decorative={false}
      tabIndex={0}
      aria-label="Resize the list"
      aria-valuenow={width}
      aria-valuemin={STRIP}
      aria-valuemax={MOST}
      title="Drag to resize"
      className="group relative cursor-col-resize touch-none outline-none select-none after:absolute after:inset-y-0 after:-inset-x-2.5 hover:bg-primary focus-visible:bg-primary"
      onPointerDown={(e: PointerEvent<HTMLDivElement>) => {
        if (e.button !== 0) return;
        // No text is selected on the way.
        e.preventDefault();
        e.currentTarget.focus({ preventScroll: true });
        e.currentTarget.setPointerCapture(e.pointerId);
        from.current = { x: e.clientX, width };
      }}
      onPointerMove={(e: PointerEvent<HTMLDivElement>) => {
        if (from.current) move(from.current.width + e.clientX - from.current.x);
      }}
      onPointerUp={stop}
      onPointerCancel={stop}
      onDoubleClick={() => move(USUAL)}
      onKeyDown={(e: KeyboardEvent<HTMLDivElement>) => {
        const to = keys[e.key];
        if (to === undefined) return;
        e.preventDefault();
        move(to);
      }}
    >
      <span className="sticky top-1/2 z-10 -ml-1.5 flex h-5 w-3 items-center justify-center rounded-sm border border-border bg-card text-muted-foreground group-hover:border-primary group-hover:text-primary group-focus-visible:border-primary group-focus-visible:text-primary">
        <GripVertical className="size-2.5" aria-hidden="true" />
      </span>
    </Separator>
  );
}
