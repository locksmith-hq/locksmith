// A few words or a number with a list behind it, which shows when the user points at it or comes to it with the keyboard.
import { useRef, useState, type KeyboardEvent, type ReactElement, type ReactNode } from "react";
import { Tooltip, TooltipContent, TooltipProvider, TooltipTrigger } from "@locksmith-hq/ui/tooltip";

/** How many lines come in one after the other. The rest is below the fold, or there at once. */
const CASCADE = 8;
/** More than so many are a list that moves, and it fades out at its end to say so. */
const FITS = 11;
/** How far one press of an arrow key moves a long list, in pixels. */
const STEP = 44;

interface Card {
  /** Above the list. */
  header?: ReactNode;
  lines: { key: string; body: ReactNode }[];
  /** Below the last line: "and 3 more". */
  more?: ReactNode;
}

interface TipProps extends Card {
  /** What it stands for, read aloud where `children` does not say it. */
  label?: string;
  className?: string;
  children: ReactNode;
}

export const Tip = ({ label, className = "", children, ...card }: TipProps) => (
  <TipOn
    {...card}
    stays
    control={
      <button
        type="button"
        aria-label={label}
        className={`group inline-flex cursor-default items-center rounded-md border-0 bg-transparent px-1.5 py-0.5 outline-none [font:inherit] focus-visible:ring-2 focus-visible:ring-ring ${className}`}
      >
        {children}
      </button>
    }
  />
);

/** The same card on a control that does something of its own when it is pressed. `stays`: a press only shows the card. */
export function TipOn({ control, stays, header, lines, more }: Card & { control: ReactElement; stays?: boolean }) {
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
        <TooltipTrigger
          asChild
          onKeyDown={scroll}
          // A tooltip shuts on a press. Whoever presses here wants to see it, and a finger cannot point.
          {...(stays && {
            onPointerDown: (e) => e.preventDefault(),
            onClick: (e) => {
              e.preventDefault();
              setOpen(true);
            },
          })}
        >
          {control}
        </TooltipTrigger>
        <TooltipContent
          side="bottom"
          align="start"
          sideOffset={6}
          collisionPadding={12}
          // A small card like the menus, not the plate that says one word, so it needs no arrow either.
          className="block max-w-md min-w-52 overflow-hidden rounded-xl border border-(--input) bg-popover p-0 text-popover-foreground shadow-lg [&>span>svg.bg-foreground]:hidden!"
        >
          {header}
          {lines.length > 0 && (
            <span
              ref={list}
              data-list=""
              className={`grid gap-2 overflow-y-auto overscroll-contain px-3 pt-2.5 ${lines.length > FITS ? "max-h-72 mask-b-from-80% pb-8" : "pb-3"}`}
            >
              {lines.map(({ key, body }, i) => (
                <span
                  key={key}
                  className="animate-in wrap-anywhere duration-200 fill-mode-backwards fade-in-0 slide-in-from-left-1.5 motion-reduce:animate-none"
                  style={{ animationDelay: `${i < CASCADE ? i * 25 : 0}ms` }}
                >
                  {body}
                </span>
              ))}
              {more && <span className="text-muted-foreground">{more}</span>}
            </span>
          )}
        </TooltipContent>
      </Tooltip>
    </TooltipProvider>
  );
}
