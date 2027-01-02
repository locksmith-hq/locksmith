// Clock helpers for the console's sample data and labels.
import { useSyncExternalStore } from "react";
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

// Absolute times. Times are stored in UTC and shown, by default, in the viewer's own time zone, the one their browser
// reports. Each viewer can switch the console to UTC instead (Settings > Time zone); the choice is kept in this browser.
// Limits that reset on a UTC boundary are still shown as the moment they reset in the zone the viewer chose.

/** Which zone the console shows times in: the browser's own ("local", the default) or UTC. */
export type TimeZonePref = "local" | "utc";
export const TIME_ZONE_PREF_KEY = "ls.timeZonePref";

const readPref = (): TimeZonePref => {
  try {
    return globalThis.localStorage?.getItem(TIME_ZONE_PREF_KEY) === "utc" ? "utc" : "local";
  } catch {
    return "local";
  }
};
let pref: TimeZonePref = readPref();
const listeners = new Set<() => void>();

/** The zone the viewer chose to see times in. */
export const getTimeZonePref = (): TimeZonePref => pref;
/** Show times in `p` from now on, keep the choice in this browser and tell every subscriber. */
export function setTimeZonePref(p: TimeZonePref) {
  if (p === pref) return;
  pref = p;
  try {
    if (p === "local") globalThis.localStorage?.removeItem(TIME_ZONE_PREF_KEY);
    else globalThis.localStorage?.setItem(TIME_ZONE_PREF_KEY, p);
  } catch {
    // Storage off (private mode): the choice holds until the page reloads.
  }
  for (const l of listeners) l();
}
/** Call `fn` when the viewer switches zones; returns the unsubscribe. Fits React's `useSyncExternalStore`. */
export function subscribeTimeZonePref(fn: () => void) {
  listeners.add(fn);
  return () => {
    listeners.delete(fn);
  };
}

/** The viewer's zone choice, re-rendering the caller when it changes. */
export const useTimeZonePref = () => useSyncExternalStore(subscribeTimeZonePref, getTimeZonePref, getTimeZonePref);

/** The IANA zone the formatters use: "UTC", or undefined for the browser's own. */
const shownZone = () => (pref === "utc" ? "UTC" : undefined);
/** A moment as epoch seconds, an ISO string or a Date. */
export type Moment = number | string | Date;
const toDate = (t: Moment) => (typeof t === "number" ? new Date(t * 1000) : new Date(t));
// A new formatter per call: a cached one would keep the zone it was made in, and the zone can change (the preference,
// or the browser's own when tests set TZ).
const fmt = (t: Moment, o: Intl.DateTimeFormatOptions) =>
  new Intl.DateTimeFormat(undefined, { ...o, timeZone: shownZone() }).format(toDate(t));

/** The viewer's time zone, as the browser names it ("Asia/Jerusalem"). */
export const localZone = () => Intl.DateTimeFormat().resolvedOptions().timeZone;
/** The zone times are shown in, by name: "UTC" or the browser's ("Asia/Jerusalem"). */
export const shownZoneName = () => shownZone() ?? localZone();
/** A short label for the shown zone at moment `t` (the offset can change with the season): "UTC" or "GMT+2". */
export const zoneLabel = (t: Moment = Date.now() / 1000) => {
  if (pref === "utc") return "UTC";
  const part = new Intl.DateTimeFormat("en-US", { timeZoneName: "shortOffset" })
    .formatToParts(toDate(t))
    .find((p) => p.type === "timeZoneName");
  return part?.value ?? localZone();
};
/** The exact moment in ISO 8601 UTC, "2026-12-12T13:04:00Z": for a `title`, so hovering any shown time gives it. */
export const isoUtc = (t: Moment) => toDate(t).toISOString().replace(".000Z", "Z");

/** "Dec 12, 2026, 3:04 PM" in the shown zone and the viewer's locale; with `zone`, "… 3:04 PM GMT+2". */
export const localDateTime = (t: Moment, opts: { zone?: boolean } = {}) => {
  const s = fmt(t, { dateStyle: "medium", timeStyle: "short" });
  return opts.zone ? `${s} ${zoneLabel(t)}` : s;
};
/** A hover title for a relative time ("3m ago"): the moment in the shown zone with its label, then in ISO UTC. */
export const timeTitle = (t: Moment) => `${localDateTime(t, { zone: true })} (${isoUtc(t)})`;
/** "Dec 12" in the shown zone and the viewer's locale. */
export const localDay = (t: Moment) => fmt(t, { month: "short", day: "numeric" });
/** "Dec 12, 2026" in the shown zone and the viewer's locale. */
export const localDate = (t: Moment) => fmt(t, { day: "numeric", month: "short", year: "numeric" });
/** "Dec 12, 2026" always in the browser's zone, whatever the viewer chose: for an end date they picked as a calendar
 * day (stored as the end of that local day), which would move a day if shown in another zone. */
export const pickedDate = (t: Moment) =>
  new Intl.DateTimeFormat(undefined, { day: "numeric", month: "short", year: "numeric" }).format(toDate(t));
/** "Fri" in the shown zone and the viewer's locale. */
export const localWeekday = (t: Moment) => fmt(t, { weekday: "short" });
/** The clock, "15:04" or "3:04 PM" as the viewer's locale writes it; with `seconds`, "15:04:05". */
export const localTime = (t: Moment, opts: { seconds?: boolean } = {}) =>
  fmt(t, { hour: "numeric", minute: "2-digit", ...(opts.seconds ? { second: "2-digit" } : {}) });
/** Any other parts of a moment, in the shown zone and the viewer's locale. */
export const formatMoment = (t: Moment, o: Intl.DateTimeFormatOptions) => fmt(t, o);
/** Whether two moments fall on the same calendar day in the shown zone. */
export const sameShownDay = (a: Moment, b: Moment) =>
  fmt(a, { year: "numeric", month: "numeric", day: "numeric" }) ===
  fmt(b, { year: "numeric", month: "numeric", day: "numeric" });
/** The clock alone for a moment today, "Dec 12 15:04" for any other day. */
export const shortWhen = (t: Moment, opts: { seconds?: boolean } = {}) =>
  sameShownDay(t, new Date()) ? localTime(t, opts) : `${localDay(t)} ${localTime(t, opts)}`;
/** The start of the shown day `ago` days before the one holding `ts`, epoch seconds. Steps by calendar day, so a day
 * that is 23 or 25 hours long (a clock change) still starts at local midnight. In UTC, days start at UTC midnight. */
export const localDayStart = (ts: number, ago = 0) => {
  if (pref === "utc") return (Math.floor(ts / DAY) - ago) * DAY;
  const d = new Date(ts * 1000);
  d.setHours(0, 0, 0, 0);
  d.setDate(d.getDate() - ago);
  return d.getTime() / 1000;
};
/** When a monthly plan counter resets: the start of the next calendar month in UTC, which the server counts by. Show
 * it with `localDateTime`, so the viewer sees the moment in the zone they chose. */
export const monthlyReset = (ts: number) => {
  const d = new Date(ts * 1000);
  return Date.UTC(d.getUTCFullYear(), d.getUTCMonth() + 1, 1) / 1000;
};

const pad = (n: number) => String(n).padStart(2, "0");
/** A day in the browser's own time zone as YYYY-MM-DD: what a date field holds. */
export const dayField = (d: Date) => `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
/** A time of day in the browser's own time zone as HH:MM: what a time field holds. */
export const timeField = (d: Date) => `${pad(d.getHours())}:${pad(d.getMinutes())}`;
