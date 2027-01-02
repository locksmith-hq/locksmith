// What the component tests of every web app need before they run.

// jsdom lacks these browser APIs, which the kit's parts and motion use (menu placement, the sidebar's mobile check).
class NoopObserver {
  observe() {}
  unobserve() {}
  disconnect() {}
}
globalThis.ResizeObserver ??= NoopObserver as unknown as typeof ResizeObserver;
globalThis.IntersectionObserver ??= NoopObserver as unknown as typeof IntersectionObserver;
// Not in the node environment of a prerender test.
if (typeof window !== "undefined") {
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
}

export {};
