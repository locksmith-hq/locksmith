import { afterEach, describe, expect, it } from "vitest";
import { flagOn, flagValue, liveFlags, setLiveFlags } from "./flags";

describe("release toggles", () => {
  afterEach(() => setLiveFlags(null));

  it("use the code default with no answer from the API", () => {
    expect(flagOn("console.new-billing")).toBe(false);
    expect(flagOn("console.new-billing", true)).toBe(true);
  });

  it("follow the values the API serves", () => {
    setLiveFlags({
      flags: {
        "console.new-billing": { result: true },
        "console.kms-filters": { result: false },
        "console.page-size": { result: 50 },
      },
    });
    expect(flagOn("console.new-billing")).toBe(true);
    expect(flagOn("console.kms-filters", true)).toBe(false);
    expect(flagValue("console.page-size", 20)).toBe(50);
  });

  it("fall back when a flag is off, missing or of another type", () => {
    setLiveFlags({ flags: { "console.old-page": { result: null }, "console.size": { result: "big" } } });
    expect(liveFlags.has("console.old-page")).toBe(false);
    expect(flagOn("console.old-page", true)).toBe(true);
    expect(flagOn("console.unknown", true)).toBe(true);
    expect(flagValue("console.size", 10)).toBe(10);
  });

  it("forget the previous workspace's answer", () => {
    setLiveFlags({ flags: { "console.new-billing": { result: true } } });
    setLiveFlags(null);
    expect(flagOn("console.new-billing")).toBe(false);
  });
});
