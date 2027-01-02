// @vitest-environment jsdom
import { expect, test } from "vitest";
import "./test-setup";

test("jsdom gets the browser APIs that the kit's parts ask for", () => {
  const seen = new ResizeObserver(() => {});
  seen.observe(document.body);
  seen.unobserve(document.body);
  seen.disconnect();
  expect(new IntersectionObserver(() => {})).toBeDefined();
  const wide = window.matchMedia("(min-width: 1px)");
  const changed = () => {};
  wide.addEventListener("change", changed);
  wide.removeEventListener("change", changed);
  expect(wide.media).toContain("min-width");
  document.body.scrollIntoView();
  document.body.releasePointerCapture(1);
  expect(document.body.hasPointerCapture(1)).toBe(false);
  expect(document.elementsFromPoint(0, 0)).toEqual([]);
  expect(document.elementFromPoint(0, 0)).toBeNull();
});
