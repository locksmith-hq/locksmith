// Clock helpers for the console's sample data and labels.
/** Page-load time in epoch seconds; "ago" and "in" labels are relative to it. */
export const NOW = Math.floor(Date.now() / 1000);

export const MIN = 60,
  HOUR = 3600,
  DAY = 86400;
export const plural = (n: number, w: string) => `${n} ${n === 1 ? w : `${w}s`}`;
/** A span of whole days as people say it: "12d" up to two months, then "3 months", then "10 years". */
export const days = (d: number) => {
  if (d < 60) return `${d}d`;
  const months = Math.round(d / 30.44);
  return months < 24 ? `${months} months` : plural(Math.round(d / 365.25), "year");
};
/** "3m ago", "2d ago", "3 months ago"; `null` reads "never". */
export const ago = (ts: number | null) => {
  if (ts === null) return "never";
  const s = NOW - ts;
  return s < 60
    ? "just now"
    : s < HOUR
      ? `${Math.floor(s / 60)}m ago`
      : s < DAY
        ? `${Math.floor(s / HOUR)}h ago`
        : `${days(Math.floor(s / DAY))} ago`;
};
/** "in 5h", "in 12d", "in 10 years"; `null` reads "never". Rounded, not up, to the largest unit it reaches: a 1-day link seen a
 * moment after it was made still says 1d. */
export const inTime = (ts: number | null) => {
  if (ts === null) return "never";
  const s = ts - NOW;
  if (s <= 0) return "now";
  const m = Math.max(1, Math.round(s / MIN));
  if (m < 60) return `in ${m}m`;
  const h = Math.round(s / HOUR);
  if (h < 24) return `in ${h}h`;
  return `in ${days(Math.round(s / DAY))}`;
};

// Absolute times. The console shows every date and time in the viewer's own time zone, the one their browser
// reports, never in UTC: limits that reset on a UTC boundary are still shown as the local moment they reset.
const DATE_TIME: Intl.DateTimeFormatOptions = {
  dateStyle: "medium",
  timeStyle: "short",
};
/** "Dec 12, 2026, 3:04 PM" in the viewer's time zone and locale. */
export const localDateTime = (ts: number) => new Intl.DateTimeFormat(undefined, DATE_TIME).format(ts * 1000);
/** "Dec 12" in the viewer's time zone and locale. */
export const localDay = (ts: number) =>
  new Intl.DateTimeFormat(undefined, { month: "short", day: "numeric" }).format(ts * 1000);
/** The viewer's time zone, as the browser names it ("Asia/Jerusalem"). */
export const localZone = () => Intl.DateTimeFormat().resolvedOptions().timeZone;
/** The start of the viewer's local day `ago` days before the one holding `ts`, epoch seconds. Steps by calendar day,
 * so a day that is 23 or 25 hours long (a clock change) still starts at local midnight. */
export const localDayStart = (ts: number, ago = 0) => {
  const d = new Date(ts * 1000);
  d.setHours(0, 0, 0, 0);
  d.setDate(d.getDate() - ago);
  return d.getTime() / 1000;
};
/** When a monthly plan counter resets: the start of the next calendar month in UTC, which the server counts by. Show
 * it with `localDateTime`, so the viewer sees their own clock's moment. */
export const monthlyReset = (ts: number) => {
  const d = new Date(ts * 1000);
  return Date.UTC(d.getUTCFullYear(), d.getUTCMonth() + 1, 1) / 1000;
};
