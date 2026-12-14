import { useEffect, useId, useRef, useState } from "react";
import type { ComponentProps, CSSProperties, ReactNode } from "react";
import { cn } from "cn";
import { Button } from "../button";
import { useLabels } from "../labels";

export interface ClampedTextProps extends Omit<ComponentProps<"div">, "children"> {
  /** The text. Long text is cut to `lines` lines with a Show more button; the whole text stays in the page. */
  children: ReactNode;
  /**
   * How many lines show before Show more.
   * @default 3
   */
  lines?: number;
  /** Starts open, showing the whole text. */
  defaultOpen?: boolean;
}

// Text of unknown length, such as what another system says about itself: a few lines, then Show more to read the
// rest in place. The button appears only when the text is cut, and the cut is visual only, so screen readers,
// find in page and copy get the whole text.
export function ClampedText({
  children,
  lines = 3,
  defaultOpen = false,
  className,
  style,
  ...props
}: ClampedTextProps) {
  const t = useLabels();
  const id = useId();
  const text = useRef<HTMLDivElement>(null);
  const [open, setOpen] = useState(defaultOpen);
  const [cut, setCut] = useState(false);
  useEffect(() => {
    const el = text.current;
    if (!el || open) return;
    const measure = () => setCut(el.scrollHeight > el.clientHeight + 1);
    measure();
    // The width decides where lines break, so a narrower column (a phone, a resized panel) can cut text that fit.
    if (typeof ResizeObserver === "undefined") return;
    const ro = new ResizeObserver(measure);
    ro.observe(el);
    return () => ro.disconnect();
  }, [open, lines, children]);
  return (
    <div
      data-slot="clamped-text"
      className={cn("ls-clamp", className)}
      style={{ "--ls-clamp-lines": lines, ...style } as CSSProperties}
      {...props}
    >
      <div ref={text} id={id} data-clamped={!open || undefined} className="ls-clamp-text">
        {children}
      </div>
      {(cut || open) && (
        <Button
          type="button"
          variant="link"
          size="xs"
          className="ls-clamp-toggle h-auto p-0 text-xs"
          aria-expanded={open}
          aria-controls={id}
          onClick={() => setOpen((o) => !o)}
        >
          {open ? t.showLess : t.showMore}
        </Button>
      )}
    </div>
  );
}
