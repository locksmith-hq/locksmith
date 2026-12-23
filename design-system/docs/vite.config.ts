import { resolve } from "node:path";
import tailwindcss from "@tailwindcss/vite";
import { defineConfig } from "vitest/config";

import { coverage } from "../../scripts/web-coverage";

// The kit is read from source, so the site never waits for its build.
const ui = resolve(import.meta.dirname, "../ui");

export default defineConfig({
  plugins: [tailwindcss()],
  build: {
    rollupOptions: {
      // shadcn, Radix and lucide mark their modules "use client"; that means nothing in a client-only bundle.
      onwarn(w, warn) {
        if (w.code !== "MODULE_LEVEL_DIRECTIVE" && w.code !== "SOURCEMAP_ERROR") warn(w);
      },
    },
  },
  test: {
    environment: "jsdom",
    setupFiles: ["./src/setup.ts"],
    // The kit's components are tested here, so this gate covers both, each on its own: neither hides behind the other.
    coverage: {
      ...coverage,
      allowExternal: true,
      include: [...coverage.include, "**/design-system/ui/src/**/*.{ts,tsx}"],
      // Thresholds match paths from this folder; a pattern that matches no file passes without a word.
      thresholds: { "src/**": coverage.thresholds, "../ui/src/**": coverage.thresholds },
    },
  },
  resolve: {
    dedupe: ["react", "react-dom"],
    alias: [
      { find: /^@locksmith-hq\/ui\/styles$/, replacement: `${ui}/styles/index.css` },
      { find: /^@locksmith-hq\/ui\/styles\/(.+)$/, replacement: `${ui}/styles/$1` },
      { find: /^@locksmith-hq\/ui\/([^/]+)$/, replacement: `${ui}/src/$1/index.tsx` },
    ],
  },
});
