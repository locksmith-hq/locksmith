import type { ComponentProps } from "react";
import { cn } from "cn";
import { BookOpen } from "lucide-react";

export interface DocsChipProps extends Omit<ComponentProps<"a">, "href"> {
  /** The docs page (and section) that explains this part of the product. Opens in a new tab. */
  href: string;
}

// A small link to the docs: a chip with a book. Put it beside what it explains, only where docs really help.
export function DocsChip({ href, className, children = "Docs", ...props }: DocsChipProps) {
  return (
    <a
      data-slot="docs-chip"
      href={href}
      target="_blank"
      rel="noreferrer"
      className={cn("ls-chip ls-docs-chip", className)}
      {...props}
    >
      <BookOpen aria-hidden="true" />
      {children}
    </a>
  );
}
