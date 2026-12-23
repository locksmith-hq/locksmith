import { ChevronLeft, ChevronRight } from "lucide-react";
import { cn } from "cn";
import { useId } from "react";
import type { ComponentProps } from "react";
import { Button } from "../button";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "../select";
import { Label } from "../label";
import { small } from "../classes/classes.js";

export interface PagerBarProps extends Omit<ComponentProps<"nav">, "children"> {
  /** How many rows there are in all. */
  total: number;
  /** What a row is, in the plural: "secrets". */
  noun: string;
  /** The page on screen, from 1. */
  page: number;
  /** Rows on a page. */
  size: number;
  /** Called with the page and the rows on it. A new size keeps the first row you were looking at on the page. */
  onPageChange: (page: number, size: number) => void;
  /**
   * The sizes to choose from.
   * @default [10, 25, 50]
   */
  sizes?: number[];
}

export function PagerBar({
  total,
  noun,
  page: asked,
  size,
  onPageChange,
  sizes = [10, 25, 50],
  className,
  ...props
}: PagerBarProps) {
  const pages = Math.max(1, Math.ceil(total / size));
  // A filter can leave fewer pages than the one asked for.
  const page = Math.min(Math.max(asked, 1), pages);
  const id = useId();
  const first = total ? (page - 1) * size + 1 : 0;
  return (
    <nav
      data-slot="pager-bar"
      aria-label={`Pages of ${noun}`}
      className={cn("flex flex-wrap items-center gap-x-5 gap-y-2 border-t px-4 py-2", small, className)}
      {...props}
    >
      <p role="status" className="mr-auto whitespace-nowrap tabular-nums">
        <b className="font-semibold">
          {first} to {Math.min(page * size, total)}
        </b>{" "}
        <span className="text-muted-foreground">
          of {total.toLocaleString("en")} {noun}
        </span>
      </p>
      <div className="flex items-center gap-2 whitespace-nowrap">
        <Label htmlFor={id} className="font-normal text-muted-foreground">
          Rows
        </Label>
        <Select
          value={String(size)}
          onValueChange={(v) => onPageChange(Math.floor(Math.max(first - 1, 0) / Number(v)) + 1, Number(v))}
        >
          <SelectTrigger id={id} size="sm" className="w-18">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            {sizes.map((s) => (
              <SelectItem key={s} value={String(s)}>
                {s}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
      </div>
      <div className="flex items-center gap-1">
        <Button
          type="button"
          size="icon-sm"
          variant="outline"
          aria-label="Previous page"
          disabled={page === 1}
          onClick={() => onPageChange(page - 1, size)}
        >
          <ChevronLeft aria-hidden />
        </Button>
        <span className="min-w-20 text-center whitespace-nowrap tabular-nums">
          Page {page} of {pages}
        </span>
        <Button
          type="button"
          size="icon-sm"
          variant="outline"
          aria-label="Next page"
          disabled={page === pages}
          onClick={() => onPageChange(page + 1, size)}
        >
          <ChevronRight aria-hidden />
        </Button>
      </div>
    </nav>
  );
}
