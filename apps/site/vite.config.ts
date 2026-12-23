import { defineConfig } from "vitest/config";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";

import { coverage } from "../../scripts/web-coverage";

// The site: the home page and pages of their own (products/, pricing/, the legal pages), built to dist/. Cloudflare serves dist/ (wrangler.jsonc,
// public/_headers); VITE_WAITLIST_URL names the endpoint the waiting list form posts to.
// SENTRY_SOURCEMAPS=1 also writes hidden source maps (no sourceMappingURL in the bundles) for the deploy to upload to
// Sentry and then delete before publishing.
export default defineConfig({
  plugins: [react(), tailwindcss()],
  build: {
    outDir: "dist",
    sourcemap: process.env.SENTRY_SOURCEMAPS === "1" ? "hidden" : false,
    rollupOptions: {
      input: [
        "index.html",
        "products/index.html",
        // One page for each product in content.ts.
        ...["console", "desktop", "cli", "gateway", "mcp", "plugins", "action", "sdk"].map(
          (id) => `products/${id}/index.html`,
        ),
        "pricing/index.html",
        // The legal pages, all drawn by src/legal-page.tsx from src/legal/.
        ...["terms", "privacy", "acceptable-use", "dpa", "subprocessors"].map((id) => `${id}/index.html`),
      ],
    },
  },
  // The kit ships source with CSS imports, so the prerender bundle (prerender.mjs) builds it in.
  ssr: { noExternal: ["@locksmith-hq/ui"] },
  server: { port: 5174, strictPort: true },
  test: { environment: "jsdom", setupFiles: ["./src/setup.ts"], globals: true, coverage },
});
