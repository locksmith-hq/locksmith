// The times in which nothing was recorded, because the user had quit the app and Agent Audit stops with it.
/** A time in which nothing was recorded, in milliseconds since 1970. */
export interface Pause {
  from: number;
  to: number;
}

const MINUTE = 60_000;

/** "Not recorded from 2:04 PM to 4:40 PM." Several that nothing was recorded between are told as one. */
export function saidOf(pauses: Pause[], now = Date.now()): string {
  const from = Math.min(...pauses.map((p) => p.from));
  const to = Math.max(...pauses.map((p) => p.to));
  const day = (at: number) => new Date(at).toDateString();
  const today = day(from) === day(now) && day(to) === day(now);
  const at = (t: number) =>
    new Date(t).toLocaleString(undefined, {
      ...(!today && { month: "short", day: "numeric" }),
      hour: "numeric",
      minute: "2-digit",
    });
  if (pauses.length > 1) return `Not recorded ${pauses.length} times from ${at(from)} to ${at(to)}.`;
  if (to - from < MINUTE) return `Not recorded for a moment at ${at(from)}.`;
  return `Not recorded from ${at(from)} to ${at(to)}.`;
}

/** Above which row each stands: the first that ended before it. Newer ones are above, but a row keeps its place while its
 * agent works. One from before all rows has none. */
export function pausesAbove(rows: { key: string; last_at: string }[], pauses: Pause[] = []): Map<string, Pause[]> {
  const above = new Map<string, Pause[]>();
  for (const p of pauses) {
    const row = rows.find((r) => Date.parse(r.last_at) <= p.from);
    if (row) above.set(row.key, [...(above.get(row.key) ?? []), p]);
  }
  return above;
}
