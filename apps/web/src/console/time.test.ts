import { describe, expect, it } from "vitest";
import { DAY, HOUR, MIN, NOW, inTime } from "./time";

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
