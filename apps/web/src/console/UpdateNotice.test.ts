import { describe, expect, it } from "vitest";
import { shownUpdate } from "./UpdateNotice";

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
