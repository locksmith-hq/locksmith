// "6 sites reached", which says which ones when the user points at it or comes to it with the keyboard.
import { useRef, useState, type KeyboardEvent } from "react";
import { Tooltip, TooltipContent, TooltipProvider, TooltipTrigger } from "@locksmith-hq/ui/tooltip";
import { Globe } from "lucide-react";
import { plain } from "./recordings-model";
import { plural } from "./recordings-moments";

/** How many lines come in one after the other. The rest is below the fold, or there at once. */
const CASCADE = 8;
/** More than so many are a list that moves, and it fades out at its end to say so. */
const FITS = 11;
/** How far one press of an arrow key moves a long list, in pixels. */
const STEP = 44;

/** `names`: the sites that are known, the one reached most often first. `total`: how many there are. */
export function Sites({ names, total = names.length }: { names: string[]; total?: number }) {
  const [open, setOpen] = useState(false);
  const list = useRef<HTMLSpanElement>(null);
  const label = `${plural(total, "site")} reached`;
  const icon = "size-3.5 flex-none";
  if (!names.length)
    return (
      <span className="inline-flex items-center gap-1.5">
        <Globe className={icon} aria-hidden="true" />
        {label}
      </span>
    );
  // The focus stays on the button, so its keys move the list.
  const scroll = (e: KeyboardEvent) => {
    const by = { ArrowDown: STEP, ArrowUp: -STEP }[e.key];
    if (!by || !open) return;
    e.preventDefault();
    list.current?.scrollBy({ top: by });
  };
  const left = total - names.length;
  return (
    <TooltipProvider delayDuration={80}>
      <Tooltip open={open} onOpenChange={setOpen}>
        <TooltipTrigger asChild>
          <button
            type="button"
            // A tooltip shuts on a press. Whoever presses wants to see it, and a finger cannot point.
            onPointerDown={(e) => e.preventDefault()}
            onClick={(e) => {
              e.preventDefault();
              setOpen(true);
            }}
            onKeyDown={scroll}
            className="group -mx-1.5 -my-0.5 inline-flex cursor-default items-center gap-1.5 rounded-md border-0 bg-transparent px-1.5 py-0.5 text-inherit transition-colors duration-200 outline-none [font:inherit] hover:text-foreground focus-visible:text-foreground focus-visible:ring-2 focus-visible:ring-ring data-[state=delayed-open]:text-foreground data-[state=instant-open]:text-foreground"
          >
            <Globe
              className={`${icon} transition-[transform,color] duration-500 ease-out group-hover:rotate-y-360 group-hover:text-(--brand-text) group-focus-visible:rotate-y-360 group-focus-visible:text-(--brand-text) motion-reduce:transition-none`}
              aria-hidden="true"
            />
            {/* A dotted line says that there is more, and a solid one is drawn over it. */}
            <span className="relative underline decoration-(--input) decoration-dotted underline-offset-4 transition-colors group-hover:decoration-transparent group-focus-visible:decoration-transparent after:absolute after:inset-x-0 after:-bottom-0.5 after:h-px after:origin-left after:scale-x-0 after:bg-(--brand-text) after:transition-transform after:duration-300 after:ease-out group-hover:after:scale-x-100 group-focus-visible:after:scale-x-100 motion-reduce:after:transition-none">
              {label}
            </span>
          </button>
        </TooltipTrigger>
        <TooltipContent side="bottom" align="start" sideOffset={6} collisionPadding={12} className="block p-0">
          <span
            ref={list}
            className={`grid overflow-y-auto overscroll-contain px-2.5 pt-1.5 ${names.length > FITS ? "max-h-60 mask-b-from-80% pb-8" : "pb-1.5"}`}
          >
            {names.map((name, i) => (
              <span
                key={name}
                className="animate-in py-0.5 wrap-anywhere duration-200 fill-mode-backwards fade-in-0 slide-in-from-left-1.5 motion-reduce:animate-none"
                style={{ animationDelay: `${i < CASCADE ? i * 25 : 0}ms` }}
              >
                {plain(name)}
              </span>
            ))}
            {left > 0 && <span className="py-0.5 opacity-70">and {left.toLocaleString("en-US")} more</span>}
          </span>
        </TooltipContent>
      </Tooltip>
    </TooltipProvider>
  );
}
