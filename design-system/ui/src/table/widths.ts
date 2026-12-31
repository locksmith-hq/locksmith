/** How wide the columns are in pixels, by name, as the user left them. */
export type Shares = Record<string, number>;

/** No column gets narrower than this. */
export const LEAST = 64;

/** The widths of these columns in `room`. What there is more or less than when they were resized goes to the wide ones: a
 * column of dates needs as much in any window. One that was hidden then gets as much as the others have on average. Where
 * all do not fit, the table is wider than its room and scrolls. */
export function fit(names: string[], shares: Shares, room: number): number[] {
  const known = names.flatMap((n) => (shares[n] ? [shares[n]] : []));
  const usual = known.length ? known.reduce((a, b) => a + b, 0) / known.length : LEAST;
  let widths = names.map((n) => Math.max(LEAST, shares[n] ?? usual));
  // One that gets too narrow stops at the least, and the others give the rest.
  for (const _ of names) {
    const more = room - widths.reduce((a, b) => a + b, 0);
    const parts = widths.map((w) => (more < 0 && w <= LEAST ? 0 : w * w));
    const all = parts.reduce((a, b) => a + b, 0);
    if (!all || Math.abs(more) < 0.01) break;
    widths = widths.map((w, i) => Math.max(LEAST, w + (more * parts[i]!) / all));
  }
  return widths;
}

/** The widths after the edge behind column `at` moved `by`: that one gains it and the next one loses it. Columns that are
 * hidden now keep theirs. */
export function trade(names: string[], widths: number[], at: number, by: number, had: Shares | null): Shares {
  const left = widths[at];
  const right = widths[at + 1];
  const now = [...widths];
  if (left !== undefined && right !== undefined) {
    const d = Math.max(Math.min(LEAST - left, 0), Math.min(Math.max(right - LEAST, 0), by));
    now[at] = left + d;
    now[at + 1] = right - d;
  }
  return { ...had, ...Object.fromEntries(names.map((n, i) => [n, now[i]!])) };
}
