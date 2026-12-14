import { afterEach, describe, expect, it, test } from "vitest";
import {
  DAY,
  HOUR,
  MIN,
  NOW,
  ago,
  days,
  inTime,
  TIME_ZONE_PREF_KEY,
  getTimeZonePref,
  isoUtc,
  localDate,
  localDateTime,
  localDay,
  localDayStart,
  localTime,
  localZone,
  monthlyReset,
  pickedDate,
  sameShownDay,
  setTimeZonePref,
  shortWhen,
  shownZoneName,
  subscribeTimeZonePref,
  timeTitle,
  zoneLabel,
} from "./time";

describe("inTime", () => {
  it("rounds to the nearest unit instead of up", () => {
    // A 1-day link seen a moment after it was made.
    expect(inTime(NOW + DAY - 5)).toBe("in 1d");
    expect(inTime(NOW + 1.6 * DAY)).toBe("in 2d");
    expect(inTime(NOW + HOUR + 20 * MIN)).toBe("in 1h");
  });

  it("never says in 0", () => {
    expect(inTime(NOW + HOUR - 1)).toBe("in 1h");
    expect(inTime(NOW + 59 * MIN)).toBe("in 59m");
    expect(inTime(NOW + 1)).toBe("in 1m");
    expect(inTime(NOW)).toBe("now");
    expect(inTime(null)).toBe("never");
  });
});

describe("long spans", () => {
  it("say months and years instead of hundreds of days", () => {
    expect(days(59)).toBe("59d");
    expect(days(90)).toBe("3 months");
    expect(days(400)).toBe("13 months");
    expect(days(3650)).toBe("10 years");
    expect(days(365 * 2 + 1)).toBe("2 years");
    expect(inTime(NOW + 3650 * DAY)).toBe("in 10 years");
    expect(inTime(NOW + 12 * DAY)).toBe("in 12d");
    expect(ago(NOW - 400 * DAY)).toBe("13 months ago");
    expect(ago(NOW - 3 * DAY)).toBe("3d ago");
  });
});

const TZ = process.env.TZ;
afterEach(() => {
  process.env.TZ = TZ;
  setTimeZonePref("local");
});

test("absolute times read in the browser's time zone, not UTC", () => {
  process.env.TZ = "Asia/Jerusalem";
  // 22:30 UTC on Dec 31 is already Jan 1, 00:30 in Jerusalem.
  const t = Date.UTC(2026, 11, 31, 22, 30) / 1000;
  expect(localZone()).toBe("Asia/Jerusalem");
  const jan1 = new Intl.DateTimeFormat(undefined, { month: "short", day: "numeric" }).format(new Date(2027, 0, 1));
  expect(localDay(t)).toBe(jan1);
  expect(localDateTime(t)).toContain("12:30");
  expect(localDayStart(t)).toBe(new Date(2027, 0, 1).getTime() / 1000);
  expect(localDayStart(t, 1)).toBe(new Date(2026, 11, 31).getTime() / 1000);
});

test("a day that holds a clock change still starts at local midnight", () => {
  process.env.TZ = "America/New_York";
  // Nov 1 2026 is 25 hours long in New York.
  const t = new Date(2026, 10, 2, 12).getTime() / 1000;
  expect(localDayStart(t, 1)).toBe(new Date(2026, 10, 1).getTime() / 1000);
  expect(localDayStart(t, 2)).toBe(new Date(2026, 9, 31).getTime() / 1000);
});

test("the monthly count resets at the start of the next UTC month, shown as the viewer's moment", () => {
  process.env.TZ = "Asia/Jerusalem";
  expect(monthlyReset(Date.UTC(2026, 11, 12, 9) / 1000)).toBe(Date.UTC(2027, 0, 1) / 1000);
  // A minute before the UTC month ends, it is already the next local month, and the reset is a minute away.
  expect(monthlyReset(Date.UTC(2026, 11, 31, 23, 59) / 1000)).toBe(Date.UTC(2027, 0, 1) / 1000);
  expect(localDateTime(Date.UTC(2027, 0, 1) / 1000)).toContain("2:00");
});

describe("the time zone preference", () => {
  // 22:30 UTC on Dec 31 2026: Jan 1, 00:30 in Jerusalem (GMT+2).
  const t = Date.UTC(2026, 11, 31, 22, 30) / 1000;

  test("defaults to the browser's zone and labels it with its offset", () => {
    process.env.TZ = "Asia/Jerusalem";
    expect(getTimeZonePref()).toBe("local");
    expect(shownZoneName()).toBe("Asia/Jerusalem");
    expect(zoneLabel(t)).toBe("GMT+2");
    expect(localDateTime(t, { zone: true })).toMatch(/12:30.* GMT\+2$/);
  });

  test("UTC shows UTC clocks and days, labelled UTC, and is kept in this browser", () => {
    process.env.TZ = "Asia/Jerusalem";
    setTimeZonePref("utc");
    expect(localStorage.getItem(TIME_ZONE_PREF_KEY)).toBe("utc");
    expect(shownZoneName()).toBe("UTC");
    expect(zoneLabel(t)).toBe("UTC");
    expect(localDateTime(t, { zone: true })).toMatch(/10:30.* UTC$/);
    expect(localDay(t)).toBe(
      new Intl.DateTimeFormat(undefined, { month: "short", day: "numeric" }).format(Date.UTC(2026, 11, 31)),
    );
    expect(localDayStart(t)).toBe(Date.UTC(2026, 11, 31) / 1000);
    expect(localDayStart(t, 1)).toBe(Date.UTC(2026, 11, 30) / 1000);
    expect(sameShownDay(t, Date.UTC(2026, 11, 31, 1) / 1000)).toBe(true);
    setTimeZonePref("local");
    expect(localStorage.getItem(TIME_ZONE_PREF_KEY)).toBeNull();
    expect(sameShownDay(t, Date.UTC(2026, 11, 31, 1) / 1000)).toBe(false);
  });

  test("subscribers hear a change once, and not after they leave", () => {
    let calls = 0;
    const off = subscribeTimeZonePref(() => calls++);
    setTimeZonePref("utc");
    setTimeZonePref("utc");
    expect(calls).toBe(1);
    off();
    setTimeZonePref("local");
    expect(calls).toBe(1);
  });

  test("formatters take epoch seconds, ISO strings and Dates alike", () => {
    setTimeZonePref("utc");
    const iso = "2026-12-31T22:30:00Z";
    expect(localDateTime(iso)).toBe(localDateTime(t));
    expect(localDate(new Date(iso))).toBe(localDate(t));
    expect(localTime(t)).toMatch(/10:30|22:30/);
    expect(localTime(t, { seconds: true })).toMatch(/30:00/);
  });

  test("hover titles give the exact moment in ISO UTC", () => {
    process.env.TZ = "Asia/Jerusalem";
    expect(isoUtc(t)).toBe("2026-12-31T22:30:00Z");
    expect(isoUtc("2026-12-31T22:30:00.250Z")).toBe("2026-12-31T22:30:00.250Z");
    expect(timeTitle(t)).toMatch(/GMT\+2 \(2026-12-31T22:30:00Z\)$/);
  });

  test("a picked end date stays the browser's calendar day in UTC mode", () => {
    process.env.TZ = "America/Los_Angeles";
    // The end of Dec 31 in Los Angeles is already Jan 1 in UTC.
    const end = new Date(2026, 11, 31, 23, 59, 59).toISOString();
    const dec31 = new Intl.DateTimeFormat(undefined, { day: "numeric", month: "short", year: "numeric" }).format(
      new Date(2026, 11, 31),
    );
    setTimeZonePref("utc");
    expect(pickedDate(end)).toBe(dec31);
    expect(localDate(end)).not.toBe(dec31);
  });

  test("shortWhen gives the clock alone today and the day before it otherwise", () => {
    const now = Date.now() / 1000;
    expect(shortWhen(now)).toBe(localTime(now));
    expect(shortWhen(now - 3 * 86400)).toBe(`${localDay(now - 3 * 86400)} ${localTime(now - 3 * 86400)}`);
  });
});
