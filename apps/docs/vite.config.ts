import { defineConfig, type Plugin } from "vitest/config";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";

import { pageMeta, readPages } from "./lib/pages.mjs";

// The docs site. `npm run build` (build.mjs) runs this config twice, for the browser and for prerendering, then
// writes one HTML file per page; `npm run dev` serves it as a single-page app. Where it is hosted is not decided
// here (.github/workflows/docs-deploy.yml publishes it). DOCS_BASE is the path it is served under (default /).

const VIRTUAL = "virtual:docs-pages";

/** `virtual:docs-pages`: every page's address, title, badges and headings (no text), read from content/. */
function docsPages(): Plugin {
  return {
    name: "docs-pages",
    resolveId: (id) => (id === VIRTUAL ? `\0${VIRTUAL}` : null),
    load(id) {
      if (id !== `\0${VIRTUAL}`) return null;
      const dates = process.env.NODE_ENV === "production";
      return `export const pages = ${JSON.stringify(pageMeta(readPages({ withDates: dates })))};`;
    },
    handleHotUpdate({ file, server }) {
      if (!file.endsWith(".md")) return;
      const mod = server.moduleGraph.getModuleById(`\0${VIRTUAL}`);
      if (mod) server.moduleGraph.invalidateModule(mod);
    },
  };
}

export default defineConfig({
  base: process.env.DOCS_BASE ?? "/",
  plugins: [react(), tailwindcss(), docsPages()],
  ssr: { noExternal: ["@locksmith-hq/ui"] },
  server: { port: 4321, strictPort: true },
  test: { environment: "jsdom", include: ["src/**/*.test.{ts,tsx}"] },
});
