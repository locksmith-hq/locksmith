// The address of the page being drawn: the browser's, or while prerendering (entry-server.tsx) the page being built,
// so the server and the browser draw the same links as current.
let current = typeof location === "undefined" ? "/" : location.pathname;
export const path = () => current;
export const setPath = (p: string) => {
  current = p;
};
