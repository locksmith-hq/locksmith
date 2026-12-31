import { useRef, useState } from "react";
import { Tooltip, TooltipContent, TooltipProvider, TooltipTrigger } from "@locksmith-hq/ui/tooltip";

/** Up to two lines of a text of any length. What is cut shows in full in a tooltip.
 * `whole`: the full text, when the one given is shortened already.
 * `dir`: which way it reads, for words of the user or of an agent. It stays at the left, where the page has it. */
export function Cut({
  children,
  whole = children,
  className = "line-clamp-2 wrap-anywhere",
  dir,
}: {
  children: string;
  whole?: string;
  className?: string;
  dir?: "ltr" | "rtl" | "auto";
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
          <span ref={text} dir={dir} className={`min-w-0 ${dir ? "text-left " : ""}${className}`}>
            {children}
          </span>
        </TooltipTrigger>
        <TooltipContent className="max-w-lg" side="bottom" align="start" collisionPadding={12}>
          <span dir={dir} className="block max-h-80 overflow-y-auto text-left whitespace-pre-wrap wrap-anywhere">
            {whole}
          </span>
        </TooltipContent>
      </Tooltip>
    </TooltipProvider>
  );
}
