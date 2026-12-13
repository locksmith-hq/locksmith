import { describe, expect, it } from "vitest";
import { couldNotCheck, shownUpdate } from "./UpdateNotice";

const update = { current: "0.1.0", checking: true, latest: "0.2.0", url: "https://example.test/v0.2.0" };

describe("shownUpdate", () => {
  it("shows a newer release", () => {
    expect(shownUpdate(update, null)).toEqual({ latest: "0.2.0", current: "0.1.0", url: update.url });
  });

  it("shows nothing when there is no newer release, nothing was read, or the check is off", () => {
    expect(shownUpdate({ ...update, latest: null, url: null }, null)).toBeNull();
    expect(shownUpdate(null, null)).toBeNull();
    expect(shownUpdate({ ...update, checking: false }, null)).toBeNull();
  });

  it("stays hidden once that release is dismissed, and comes back for the next one", () => {
    expect(shownUpdate(update, "0.2.0")).toBeNull();
    expect(shownUpdate({ ...update, latest: "0.3.0" }, "0.2.0")?.latest).toBe("0.3.0");
  });
});

describe("couldNotCheck", () => {
  const failed = { ...update, latest: null, url: null, checked_at: null, failed_at: "2026-12-13T00:00:00Z" };

  it("is true when the last read failed and no newer release is known", () => {
    expect(couldNotCheck(failed)).toBe(true);
  });

  it("is false when a read works, the check is off, or a newer release is already known", () => {
    expect(couldNotCheck({ ...failed, failed_at: null })).toBe(false);
    expect(couldNotCheck({ ...failed, checking: false })).toBe(false);
    expect(couldNotCheck({ ...failed, latest: "0.2.0" })).toBe(false);
    expect(couldNotCheck(null)).toBe(false);
  });
});
