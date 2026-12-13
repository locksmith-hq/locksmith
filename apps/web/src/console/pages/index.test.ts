import { expect, test } from "vitest";
import { LAZY_SAMPLE_PAGES, pageFor } from "./index";
import { pages as broker } from "./broker";
import { pages as security } from "./security";

test("the pages loaded when opened list exactly the keys their modules export", () => {
  expect([...LAZY_SAMPLE_PAGES.broker].sort()).toEqual(Object.keys(broker).sort());
  expect([...LAZY_SAMPLE_PAGES.security].sort()).toEqual(Object.keys(security).sort());
  for (const k of [...LAZY_SAMPLE_PAGES.broker, ...LAZY_SAMPLE_PAGES.security]) expect(pageFor(k)).toBeTruthy();
});
