import type { ComponentProps, ReactNode } from "react";
import { cn } from "cn";

export interface PageHeaderProps extends Omit<ComponentProps<"div">, "title"> {
  /** The page's heading. Leave it out under page tabs when the tab already names the content. */
  title?: string;
  /** 1 for the page's `h1` (default); 2 for a header under page tabs, below the page's own `h1`. */
  level?: 1 | 2;
  /** One line under the title that says what the page holds. */
  lede?: ReactNode;
}

// One per screen, or one per tab under page tabs: what this is, and its main actions (the children) on the right.
export function PageHeader({ title, level = 1, lede, className, children, ...props }: PageHeaderProps) {
  if (!title && !lede && !children) return null;
  const Heading = level === 2 ? "h2" : "h1";
  return (
    <div data-slot="page-header" data-level={level} className={cn("ls-screen-head", className)} {...props}>
      <div>
        {title ? <Heading>{title}</Heading> : null}
        {lede ? <p className="ls-lede">{lede}</p> : null}
      </div>
      {children}
    </div>
  );
}
