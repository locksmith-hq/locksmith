// A few words or a number with a list behind it, which shows when the user points at it or comes to it with the keyboard.
import { useRef, useState, type KeyboardEvent, type ReactNode } from "react";
import { Tooltip, TooltipContent, TooltipProvider, TooltipTrigger } from "@locksmith-hq/ui/tooltip";

/** How many lines come in one after the other. The rest is below the fold, or there at once. */
const CASCADE = 8;
/** More than so many are a list that moves, and it fades out at its end to say so. */
const FITS = 11;
/** How far one press of an arrow key moves a long list, in pixels. */
const STEP = 44;

export interface TipProps {
  /** What it stands for, read aloud where `children` does not say it. */
  label?: string;
  className?: string;
  children: ReactNode;
  /** Above the list. */
  header?: ReactNode;
  lines: { key: string; body: ReactNode }[];
  /** Below the last line: "and 3 more". */
  more?: ReactNode;
}

export function Tip({ label, className = "", children, header, lines, more }: TipProps) {
  const [open, setOpen] = useState(false);
  const list = useRef<HTMLSpanElement>(null);
  // The focus stays on the button, so its keys move the list.
  const scroll = (e: KeyboardEvent) => {
    const by = { ArrowDown: STEP, ArrowUp: -STEP }[e.key];
    if (!by || !open) return;
    e.preventDefault();
    list.current?.scrollBy({ top: by });
  };
  return (
    <TooltipProvider delayDuration={80}>
      <Tooltip open={open} onOpenChange={setOpen}>
        <TooltipTrigger asChild>
          <button
            type="button"
            aria-label={label}
            // A tooltip shuts on a press. Whoever presses wants to see it, and a finger cannot point.
            onPointerDown={(e) => e.preventDefault()}
            onClick={(e) => {
              e.preventDefault();
              setOpen(true);
            }}
            onKeyDown={scroll}
            className={`group inline-flex cursor-default items-center rounded-md border-0 bg-transparent px-1.5 py-0.5 outline-none [font:inherit] focus-visible:ring-2 focus-visible:ring-ring ${className}`}
          >
            {children}
          </button>
        </TooltipTrigger>
        <TooltipContent side="bottom" align="start" sideOffset={6} collisionPadding={12} className="block p-0">
          {header && <span className="block px-2.5 pt-2 font-semibold">{header}</span>}
          {lines.length > 0 && (
            <span
              ref={list}
              className={`grid overflow-y-auto overscroll-contain px-2.5 pt-1.5 ${lines.length > FITS ? "max-h-60 mask-b-from-80% pb-8" : "pb-1.5"}`}
            >
              {lines.map(({ key, body }, i) => (
                <span
                  key={key}
                  className="animate-in py-0.5 wrap-anywhere duration-200 fill-mode-backwards fade-in-0 slide-in-from-left-1.5 motion-reduce:animate-none"
                  style={{ animationDelay: `${i < CASCADE ? i * 25 : 0}ms` }}
                >
                  {body}
                </span>
              ))}
              {more && <span className="py-0.5 opacity-70">{more}</span>}
            </span>
          )}
          {header && !lines.length && <span className="block pb-2" />}
        </TooltipContent>
      </Tooltip>
    </TooltipProvider>
  );
}
