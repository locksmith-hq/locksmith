import { ChevronRight } from "lucide-react";
import { cn } from "cn";
import { useId, useState } from "react";
import type { ComponentProps, ReactNode } from "react";
import { mono, plural, press, ringIn, small } from "../classes/classes.js";
import { Pill } from "../pill";

export interface EventGroupProps extends Omit<ComponentProps<"div">, "title" | "children"> {
  /** Who did it: an `AgentLogo` at 28 pixels. */
  icon: ReactNode;
  /** What was done over and over: "codex-billing called api.stripe.com". */
  title: ReactNode;
  /** From the first to the last: "2:31 to 2:58 PM". */
  span: string;
  /** Each time it happened, newest first. */
  events: { when: string; what: string; refused?: boolean }[];
}

export function EventGroup({ icon, title, span, events, className, ...props }: EventGroupProps) {
  const [open, setOpen] = useState(false);
  const id = useId();
  const refused = events.filter((e) => e.refused).length;
  return (
    <div data-slot="event-group" className={cn("not-last:border-b", className)} {...props}>
      <button
        type="button"
        aria-expanded={open}
        aria-controls={id}
        onClick={() => setOpen(!open)}
        className={cn("flex min-h-13 w-full items-center gap-3 px-4 py-2 text-left", small, press, ringIn)}
      >
        {icon}
        <span className="min-w-0 flex-1">
          <span className="block font-medium">{title}</span>
          <span className="text-muted-foreground">
            {plural(events.length, "time")}, {span}
          </span>
        </span>
        {refused > 0 && <Pill tone="danger">{refused} refused</Pill>}
        <ChevronRight
          aria-hidden
          className={cn("size-4 text-muted-foreground transition-transform duration-180", open && "rotate-90")}
        />
      </button>
      <ol id={id} hidden={!open} className="mb-3 ml-7.5 border-l pl-7">
        {events.map((e, i) => (
          <li key={i} className={cn("flex gap-4 py-1", mono)}>
            <span className="w-20 shrink-0 text-muted-foreground">{e.when}</span>
            <span className={cn("[overflow-wrap:anywhere]", e.refused && "text-(--destructive-text)")}>
              {e.what}
              {e.refused && " (refused)"}
            </span>
          </li>
        ))}
      </ol>
    </div>
  );
}
