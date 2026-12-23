import { cn } from "cn";
import type { ComponentProps } from "react";
import { plural, quiet, small } from "../classes/classes.js";

export interface UsageStripProps extends Omit<ComponentProps<"div">, "children"> {
  /** Uses per day, oldest first; the last is today. */
  days: number[];
  /** When it was last used, in words: "2 minutes ago". */
  last: string;
}

export function UsageStrip({ days, last, className, ...props }: UsageStripProps) {
  const total = days.reduce((a, b) => a + b, 0);
  const top = Math.max(...days, 1);
  const quietDays = [...days].reverse().findIndex((n) => n > 0);
  return (
    <div data-slot="usage-strip" className={cn("flex items-center gap-3", className)} {...props}>
      <span aria-hidden className="flex h-6 w-28 shrink-0 items-end gap-px">
        {days.map((n, i) => (
          <i
            key={i}
            className={cn("min-w-0 flex-1 rounded-[1px]", n ? "bg-brand" : "bg-input")}
            style={{ height: n ? `${Math.max(16, (n / top) * 100)}%` : 2 }}
          />
        ))}
      </span>
      <span className={small}>
        {total ? (
          <>
            <span className="block">Used {last}</span>
            <span className={cn(quiet, quietDays > 13 && "text-(--warning-text)")}>
              {quietDays > 13 ? `Quiet for ${quietDays} days` : `${plural(total, "call")} in ${days.length} days`}
            </span>
          </>
        ) : (
          <>
            <span className="block text-(--warning-text)">Not used in {days.length} days</span>
            <span className={quiet}>Check before removing</span>
          </>
        )}
      </span>
    </div>
  );
}
