import { cn } from "cn";
import { useEffect, useState } from "react";
import type { ComponentProps } from "react";
import { CopyButton } from "../copy-button";
import { mono, quiet, ring, small } from "../classes/classes.js";
import { Popover, PopoverContent, PopoverTrigger } from "../popover";

/** Whole days: "12d" up to two months, then "3 months", then "2 years". */
function days(d: number): string {
  if (d < 60) return `${d}d`;
  const months = Math.round(d / 30.44);
  return months < 24 ? `${months} months` : `${Math.round(d / 365.25)} years`;
}

/** "just now", "6m ago", "in 2h", "3d ago", "8 months ago". */
export function ago(at: number, now: number): string {
  const s = Math.round(Math.abs(now - at) / 1000);
  if (s < 45) return "just now";
  const t =
    s < 3600
      ? `${Math.max(1, Math.floor(s / 60))}m`
      : s < 86_400
        ? `${Math.floor(s / 3600)}h`
        : days(Math.floor(s / 86_400));
  return at > now ? `in ${t}` : `${t} ago`;
}

export interface TimeStampProps extends Omit<ComponentProps<"button">, "children"> {
  /** The moment, in milliseconds since 1970. */
  at: number;
  /**
   * What "ago" counts from.
   * @default the clock, read again every 30 seconds
   */
  now?: number;
}

export function TimeStamp({ at, now: fixed, className, ...props }: TimeStampProps) {
  const [clock, setClock] = useState(Date.now);
  useEffect(() => {
    if (fixed !== undefined) return;
    const t = setInterval(() => setClock(Date.now()), 30_000);
    return () => clearInterval(t);
  }, [fixed]);
  const now = fixed ?? clock;
  const d = new Date(at);
  const say = (timeZone?: string) =>
    d.toLocaleString("en", { dateStyle: "medium", timeStyle: "medium", timeZone, hour12: false });
  const rows = [
    ["Your time", say()],
    ["UTC", say("UTC")],
    ["ISO 8601", d.toISOString()],
  ];
  return (
    <Popover>
      <PopoverTrigger asChild>
        <button
          type="button"
          data-slot="time-stamp"
          className={cn(
            "cursor-pointer rounded-sm underline decoration-(--control-border) decoration-dotted underline-offset-4 hover:decoration-foreground hover:decoration-solid",
            small,
            ring,
            className,
          )}
          {...props}
        >
          <time dateTime={d.toISOString()}>{ago(at, now)}</time>
        </button>
      </PopoverTrigger>
      <PopoverContent align="start" className="w-auto p-2" aria-label="Exact time">
        <dl className="grid grid-cols-[auto_auto_auto] items-center gap-x-3 pl-1">
          {rows.map(([k, v]) => (
            <div key={k} className="contents">
              <dt className={quiet}>{k}</dt>
              <dd className={mono}>{v}</dd>
              <dd>
                <CopyButton value={v} label={k} />
              </dd>
            </div>
          ))}
        </dl>
      </PopoverContent>
    </Popover>
  );
}
