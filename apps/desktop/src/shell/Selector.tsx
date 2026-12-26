import { useState, type ComponentProps, type ReactNode } from "react";
import { ChevronsUpDown } from "lucide-react";
import { Button } from "@locksmith-hq/ui/button";
import { Popover, PopoverContent, PopoverTrigger } from "@locksmith-hq/ui/popover";

interface Props {
  title: string;
  /** What the button shows, before its arrows. */
  summary: ReactNode;
  /** The open page belongs to this menu: it is marked like a sidebar link. */
  current?: boolean;
  className?: string;
  align?: "start" | "end";
  children: (shut: () => void) => ReactNode;
}

/** A button that shows what is chosen and opens a menu: the workspace and the user, as in the console. */
export function Selector({ title, summary, current, className = "", align = "start", children }: Props) {
  const [open, setOpen] = useState(false);
  return (
    <Popover open={open} onOpenChange={setOpen}>
      <PopoverTrigger asChild>
        <Button
          type="button"
          variant="ghost"
          aria-label={title}
          aria-current={current ? "page" : undefined}
          className={`justify-start gap-2.5 rounded-lg px-2 text-left text-sm font-semibold aria-[current=page]:bg-sidebar-accent ${className}`}
        >
          {summary}
          <ChevronsUpDown className="size-3.5 text-muted-foreground" />
        </Button>
      </PopoverTrigger>
      <PopoverContent
        align={align}
        aria-label={title}
        className="max-h-(--radix-popover-content-available-height) w-auto min-w-[max(250px,var(--radix-popover-trigger-width))] gap-1 p-2"
      >
        {children(() => setOpen(false))}
      </PopoverContent>
    </Popover>
  );
}

/** One line of a selector's menu. */
export function Choice({ className = "", ...props }: ComponentProps<typeof Button>) {
  return (
    <Button
      type="button"
      variant="ghost"
      className={`h-auto min-h-[42px] w-full shrink-0 justify-start gap-2.5 rounded-lg px-2.5 py-1.5 text-left text-[13px] font-semibold aria-[current=true]:bg-muted ${className}`}
      {...props}
    />
  );
}

/** The small square before a name: a picture, a letter or an icon. */
export function Tile({ brand, children }: { brand?: boolean; children: ReactNode }) {
  const tone = brand ? "bg-(--brand-weak) text-(--brand-text)" : "bg-muted text-muted-foreground";
  return (
    <span
      aria-hidden="true"
      className={`grid size-[26px] shrink-0 place-items-center overflow-hidden rounded-[7px] text-xs font-bold [&_img]:size-full [&_img]:object-cover [&_svg]:size-3.5 ${tone}`}
    >
      {children}
    </span>
  );
}

export function Problem({ children }: { children: string }) {
  return children ? (
    <p role="alert" className="max-w-[250px] px-2.5 py-1 text-xs text-(--destructive-text)">
      {children}
    </p>
  ) : null;
}
