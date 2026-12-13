import type { ComponentProps, ReactNode } from "react";
import { cn } from "cn";

export interface PageTab {
  /** Names the tab; `current` matches it. */
  id: string;
  /** What the tab reads: text, and any count or badge after it. */
  label: ReactNode;
  /** Where the tab goes. */
  href: string;
}

export interface PageTabsProps extends Omit<ComponentProps<"nav">, "aria-label"> {
  /** What the tabs move between, for screen readers: usually the page's title. */
  label: string;
  /** The tabs, in order. */
  items: PageTab[];
  /** The id of the open tab. It gets `aria-current="page"` and the brand bar. */
  current?: string;
}

// Tabs that are links to pages, not panels on one page: a nav of links, the open one marked as the current
// page. It looks like the line variant of Tabs (it carries the same data-slots) but has no tab roles, so a
// screen reader announces links and no tab panel is expected.
export function PageTabs({ label, items, current, className, ...props }: PageTabsProps) {
  return (
    <nav aria-label={label} data-slot="page-tabs" className={cn(className)} {...props}>
      <div data-slot="tabs-list" data-variant="line" className="inline-flex w-fit items-center text-muted-foreground">
        {items.map((t) => {
          const open = t.id === current;
          return (
            <a
              key={t.id}
              href={t.href}
              data-slot="tabs-trigger"
              data-state={open ? "active" : "inactive"}
              aria-current={open ? "page" : undefined}
              className="relative inline-flex items-center justify-center gap-1.5 whitespace-nowrap [&_svg]:pointer-events-none [&_svg]:shrink-0 [&_svg:not([class*='size-'])]:size-4"
            >
              {t.label}
            </a>
          );
        })}
      </div>
    </nav>
  );
}
