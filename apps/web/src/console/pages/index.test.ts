import { expect, test, vi } from "vitest";
import { LAZY_SAMPLE_PAGES, pageFor } from "./index";
import { pages as broker } from "./broker";
import { pages as security } from "./security";

test("the pages loaded when opened list exactly the keys their modules export", () => {
  expect([...LAZY_SAMPLE_PAGES.broker].sort()).toEqual(Object.keys(broker).sort());
  expect([...LAZY_SAMPLE_PAGES.security].sort()).toEqual(Object.keys(security).sort());
  for (const k of [...LAZY_SAMPLE_PAGES.broker, ...LAZY_SAMPLE_PAGES.security]) expect(pageFor(k)).toBeTruthy();
});

test("on a live workspace a paid page takes the place of an open sample-only page with its key", async () => {
  const { paid } = await import("../paid");
  const live = await import("../live");
  const own = () => null;
  paid.pages["secrets/history"] = own;
  try {
    expect(pageFor("secrets/history")).not.toBe(own);
    vi.spyOn(live, "isLive").mockReturnValue(true);
    expect(pageFor("secrets/history")).toBe(own);
    // A page that reads the API itself stays the open one.
    paid.pages["secrets/syncs"] = own;
    expect(pageFor("secrets/syncs")).not.toBe(own);
  } finally {
    delete paid.pages["secrets/history"];
    delete paid.pages["secrets/syncs"];
    vi.restoreAllMocks();
  }
});
