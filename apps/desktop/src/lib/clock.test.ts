import { expect, test, vi } from "vitest";
import { clock, date, shortClock } from "./clock";

test("times are written as the system does", () => {
  const at = new Date(2026, 11, 26, 10, 35, 12);
  expect(clock(+at)).toBe(at.toLocaleTimeString([], { hour: "numeric", minute: "2-digit", second: "2-digit" }));
  expect(shortClock(+at)).toBe(at.toLocaleTimeString([], { hour: "numeric", minute: "2-digit" }));
  expect(date(+at)).toBe(at.toLocaleDateString([], { weekday: "short", day: "numeric", month: "short" }));
});

test("a format is made once, and anew in another time zone", () => {
  const made = vi.spyOn(Intl, "DateTimeFormat");
  const zone = vi.spyOn(Date.prototype, "getTimezoneOffset").mockReturnValue(-120);
  clock(1);
  const once = made.mock.calls.length;
  for (let i = 0; i < 10; i++) clock(i);
  expect(made.mock.calls.length).toBe(once);
  zone.mockReturnValue(300);
  clock(1);
  expect(made.mock.calls.length).toBeGreaterThan(once);
  vi.restoreAllMocks();
});
