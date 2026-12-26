import { Search } from "lucide-react";
import { expect, test } from "vitest";
import { paidPages, registerPaid, type PaidPage } from "./paid";
import { pages } from "./shell/pages";

const stub = (id: string): PaidPage => ({ id, name: id, icon: Search, Page: () => null, useCount: () => undefined });

test("paid pages register once and sit between the open pages and Settings", () => {
  registerPaid(stub("recordings"));
  registerPaid(stub("recordings")); // the same id again is ignored, so a page file is safe to load twice
  registerPaid(stub("insights"));
  expect(paidPages().map((p) => p.id)).toEqual(["insights", "recordings"]); // by name, whichever loaded first

  const ids = pages().map((p) => p.id);
  // Settings stays last (the shell draws it in the footer); the paid pages come after the open pages, before it.
  expect(ids[ids.length - 1]).toBe("settings");
  expect(ids.indexOf("recordings")).toBeGreaterThan(ids.indexOf("findings"));
  expect(ids.indexOf("recordings")).toBeLessThan(ids.indexOf("settings"));
  expect(ids.indexOf("insights")).toBeLessThan(ids.indexOf("settings"));
});
