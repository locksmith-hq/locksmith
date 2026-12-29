import "@testing-library/jest-dom/vitest";
import { cleanup, configure } from "@testing-library/react";
import { afterEach } from "vitest";

afterEach(cleanup);
// How long `findBy` and `waitFor` wait at most. One second is too short for the first page of a file on a busy runner.
configure({ asyncUtilTimeout: 10_000 });

// jsdom lacks these browser APIs, which the kit's Radix parts use (select placement, the sidebar's mobile check).
class NoopObserver {
  observe() {}
  unobserve() {}
  disconnect() {}
}
globalThis.ResizeObserver ??= NoopObserver as unknown as typeof ResizeObserver;
window.matchMedia ??= ((query: string) => ({
  matches: false,
  media: query,
  onchange: null,
  addEventListener() {},
  removeEventListener() {},
  addListener() {},
  removeListener() {},
  dispatchEvent: () => false,
})) as typeof window.matchMedia;
Element.prototype.scrollIntoView ??= () => {};
Element.prototype.hasPointerCapture ??= () => false;
Element.prototype.releasePointerCapture ??= () => {};
// The code boxes (input-otp) look under the input for a password manager's badge.
document.elementFromPoint ??= () => null;
document.elementsFromPoint ??= () => [];
