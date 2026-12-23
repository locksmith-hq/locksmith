import { ArrowDown, Pause, Play } from "lucide-react";
import { cn } from "cn";
import { useEffect, useRef, useState } from "react";
import type { ComponentProps } from "react";
import { mono, plate, ringIn } from "../classes/classes.js";
import { Button } from "../button";
import { Pill } from "../pill";

interface TailEvent {
  /** Grows with every event. */
  id: number;
  when: string;
  who: string;
  what: string;
  refused?: boolean;
}

export interface LiveTailProps extends Omit<ComponentProps<"section">, "children"> {
  /** Every event so far, oldest first. The list grows as they arrive. */
  events: TailEvent[];
}

export function LiveTail({ events, className, ...props }: LiveTailProps) {
  // While paused the list stops at this event; the ones after it wait and are counted.
  const [held, setHeld] = useState<number | null>(null);
  const box = useRef<HTMLDivElement>(null);
  const shown = held === null ? events : events.filter((e) => e.id <= held);
  const waiting = events.length - shown.length;
  useEffect(() => {
    if (held === null && box.current) box.current.scrollTop = box.current.scrollHeight;
  }, [held, events.length]);
  const hold = () => setHeld(events[events.length - 1]?.id ?? 0);
  return (
    <section
      data-slot="live-tail"
      aria-label="Live activity"
      className={cn(plate, "relative overflow-hidden", className)}
      {...props}
    >
      <header className="flex items-center justify-between gap-3 border-b px-4 py-2">
        <Pill data-up={held === null || undefined} tone={held === null ? "live" : "warning"}>
          {held === null ? "Live" : "Paused"}
        </Pill>
        <Button type="button" size="xs" variant="ghost" onClick={() => (held === null ? hold() : setHeld(null))}>
          {held === null ? <Pause aria-hidden /> : <Play aria-hidden />}
          {held === null ? "Pause" : "Resume"}
        </Button>
      </header>
      <div
        ref={box}
        role="log"
        aria-label="Events"
        aria-live="off"
        tabIndex={0}
        onScroll={(e) => {
          // Scrolling up to read holds the list still, so nothing moves under the reader.
          const el = e.currentTarget;
          if (held === null && el.scrollHeight - el.scrollTop - el.clientHeight > 40) hold();
        }}
        className={cn("h-52 overflow-y-auto py-1.5", mono, ringIn)}
      >
        {shown.map((e) => (
          <p
            key={e.id}
            className="grid grid-cols-[72px_112px_minmax(0,1fr)] gap-3 px-4 py-1 hover:bg-state-hover max-sm:grid-cols-[72px_minmax(0,1fr)]"
          >
            <span className="text-muted-foreground">{e.when}</span>
            <span className="truncate max-sm:hidden">{e.who}</span>
            <span className={cn("[overflow-wrap:anywhere]", e.refused && "text-(--destructive-text)")}>
              {e.what}
              {e.refused && " (refused)"}
            </span>
          </p>
        ))}
      </div>
      {waiting > 0 && (
        <Button
          type="button"
          size="xs"
          className="absolute bottom-3 left-1/2 -translate-x-1/2"
          onClick={() => setHeld(null)}
        >
          <ArrowDown aria-hidden /> {waiting} new
        </Button>
      )}
    </section>
  );
}
