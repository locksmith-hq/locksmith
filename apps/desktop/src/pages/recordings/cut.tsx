import { useRef, useState } from "react";
import { Tooltip, TooltipContent, TooltipProvider, TooltipTrigger } from "@locksmith-hq/ui/tooltip";

/** Up to two lines of a text of any length. What is cut shows in full in a tooltip.
 * `whole`: the full text, when the one given is shortened already. */
export function Cut({
  children,
  whole = children,
  className = "line-clamp-2 wrap-anywhere",
}: {
  children: string;
  whole?: string;
  className?: string;
}) {
  const text = useRef<HTMLSpanElement>(null);
  const [open, setOpen] = useState(false);
  const isCut = () => {
    const el = text.current;
    return (
      whole !== children || (!!el && (el.scrollHeight > el.clientHeight + 1 || el.scrollWidth > el.clientWidth + 1))
    );
  };
  return (
    <TooltipProvider delayDuration={300}>
      <Tooltip open={open} onOpenChange={(to) => setOpen(to && isCut())}>
        <TooltipTrigger asChild>
          <span ref={text} className={`min-w-0 ${className}`}>
            {children}
          </span>
        </TooltipTrigger>
        <TooltipContent className="max-w-lg" side="bottom" align="start" collisionPadding={12}>
          <span className="block max-h-80 overflow-y-auto text-left whitespace-pre-wrap wrap-anywhere">{whole}</span>
        </TooltipContent>
      </Tooltip>
    </TooltipProvider>
  );
}
