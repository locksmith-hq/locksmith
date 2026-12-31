// When a recording began, when something was last added to it, how long the agent worked, and how it stands.
import { useEffect, useState, type ReactNode } from "react";
import { TimeStamp } from "@locksmith-hq/ui/time-stamp";
import type { Conversation } from "./recordings-conversations";
import { stateOf } from "./recordings-state";
import { StateBadge, type Listed } from "./recordings-table";

const DAY = 86_400_000;

/** "Dec 28, 2:05 PM" as the user's system writes it, with the year when it is another one. */
function dateOf(at: number, now: number): string {
  const year = new Date(at).getFullYear() === new Date(now).getFullYear() ? undefined : "numeric";
  return new Date(at).toLocaleString([], { month: "short", day: "numeric", hour: "numeric", minute: "2-digit", year });
}

/** "1h 24m 09s". Every part stays once it is there, so that it does not jump while it counts. */
function lengthOf(took: number): string {
  const s = Math.max(1, Math.floor(took / 1000));
  const [h, m] = [Math.floor(s / 3600), Math.floor(s / 60) % 60];
  const two = (n: number) => String(n).padStart(2, "0");
  return `${h ? `${h}h ` : ""}${h ? `${two(m)}m ` : m ? `${m}m ` : ""}${m || h ? two(s % 60) : s}s`;
}

const Column = ({ label, wide, children }: { label: string; wide?: boolean; children: ReactNode }) => (
  <div className={wide ? "min-w-20" : undefined}>
    <dt className="text-[13px] leading-5 text-muted-foreground">{label}</dt>
    <dd className="m-0 mt-0.5 flex h-6 items-center whitespace-nowrap tabular-nums">{children}</dd>
  </div>
);

/** How long ago within the last day, and the date of what is older. */
const When = ({ at, now }: { at: number; now: number }) =>
  now - at < DAY ? <TimeStamp className="text-sm" at={at} now={now} /> : <>{dateOf(at, now)}</>;

export function Times({ r }: { r: Conversation<Listed> }) {
  const [now, setNow] = useState(Date.now);
  const state = stateOf(r, now / 1000);
  const runs = state === "recording";
  // Every second only while the time counts.
  useEffect(() => {
    setNow(Date.now());
    const timer = setInterval(() => setNow(Date.now()), runs ? 1000 : 30_000);
    return () => clearInterval(timer);
  }, [runs, r.last_at]);
  const last = Date.parse(r.last_at);
  return (
    <dl className="m-0 flex flex-none flex-wrap items-start gap-x-7 gap-y-3 text-sm">
      <Column label="Created">
        <When at={Date.parse(r.began_at)} now={now} />
      </Column>
      <Column label="Last update">
        <When at={last} now={now} />
      </Column>
      <Column label="Duration" wide={runs}>
        {lengthOf(r.worked + (runs ? Math.max(0, now - last) : 0))}
      </Column>
      <Column label="Status">
        <StateBadge r={r} />
      </Column>
    </dl>
  );
}
