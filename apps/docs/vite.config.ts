import { defineConfig, type Plugin } from "vitest/config";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";

import { coverage } from "../../scripts/web-coverage";
import { pageMeta, readPages } from "./lib/pages.mjs";

// The docs site. `npm run build` (build.mjs) runs this config twice, for the browser and for prerendering, then
// writes one HTML file per page; `npm run dev` serves it as a single-page app. Cloudflare serves dist/
// (wrangler.jsonc, public/_headers). DOCS_BASE is the path it is served under (default /).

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

/** `npm run dev` only: serve search.json and the section redirects that build.mjs writes as files, so dev matches the site. */
function docsDev(): Plugin {
  return {
    name: "docs-dev",
    apply: "serve",
    configureServer(server) {
      server.middlewares.use(async (req, res, next) => {
        const base = server.config.base;
        const path = (req.url ?? "").split("?")[0]!;
        if (!path.startsWith(base)) return next();
        const route = `/${path.slice(base.length)}`;
        // Only the index and bare section roots (/secrets/) need work; every module and asset passes straight on.
        if (route !== "/search.json" && !/^\/[a-z-]+\/$/.test(route)) return next();
        try {
          const { searchIndex, sectionRedirects } = await import("./build.mjs");
          const { SECTIONS } = (await server.ssrLoadModule("/src/nav.ts")) as typeof import("./src/nav");
          const pages = readPages();
          if (route === "/search.json") {
            const sectionOf = (r: string) =>
              SECTIONS.find((s) => s.groups.some((g) => g.items.some((i) => i.route === r)))?.title ?? "Docs";
            res.setHeader("content-type", "application/json");
            return res.end(JSON.stringify(searchIndex(pages, sectionOf)));
          }
          const hop = sectionRedirects(pages, SECTIONS).find((r: { from: string }) => r.from === route);
          if (hop) {
            res.statusCode = 302;
            res.setHeader("location", `${base.replace(/\/$/, "")}${hop.to}`);
            return res.end();
          }
        } catch (e) {
          return next(e);
        }
        next();
      });
    },
  };
}

export default defineConfig({
  base: process.env.DOCS_BASE ?? "/",
  plugins: [react(), tailwindcss(), docsPages(), docsDev()],
  ssr: { noExternal: ["@locksmith-hq/ui"] },
  server: { port: 4321, strictPort: true },
  test: { environment: "jsdom", include: ["src/**/*.test.{ts,tsx}"], coverage },
});
