import { StrictMode } from "react";
import { renderToString } from "react-dom/server";

import { App, NOT_FOUND } from "./App";
import { loadSource } from "./content";
import { pageAt, pages } from "./pages";

export { pages };
export { SECTIONS, locate, readingOrder } from "./nav";

/** One page as HTML, for build.mjs to write into the template. */
export async function render(route: string): Promise<{ html: string; title: string; description: string }> {
  const page = route === NOT_FOUND ? undefined : pageAt(route);
  const source = page ? await loadSource(page.file) : null;
  const html = renderToString(
    <StrictMode>
      <App route={page ? route : NOT_FOUND} source={source} />
    </StrictMode>,
  );
  return page
    ? {
        html,
        title: page.layout === "home" ? "Locksmith docs" : `${page.title} · Locksmith docs`,
        description: page.description,
      }
    : { html, title: "Page not found · Locksmith docs", description: "This page does not exist." };
}
