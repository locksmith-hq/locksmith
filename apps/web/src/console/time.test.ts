import { afterEach, describe, expect, it, test } from "vitest";
import {
  DAY,
  HOUR,
  MIN,
  NOW,
  ago,
  days,
  inTime,
  localDateTime,
  localDay,
  localDayStart,
  localZone,
  monthlyReset,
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
