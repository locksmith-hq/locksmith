import { defineConfig } from "vitest/config";
import type { Plugin } from "vite";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";
import { coverage } from "../../scripts/web-coverage";

/** The app freezes `Object.prototype` before any page loads (`freezePrototype`). After that an object cannot be given a
 * `constructor` or `toString` of its own by assigning it, which some parts of d3 do while they load. Each is defined first
 * here, and then the assignment works. `src/frozen.test.ts` notices when that is not enough. */
const d3OnFrozenPrototype: Plugin = {
  name: "d3-on-frozen-prototype",
  transform(code, id) {
    if (!/\/d3-[a-z-]+\/dist\//.test(id)) return;
    const defined = code.replace(
      /^(\s*)((?:\w+\.)?prototype)\.(constructor|toString) = /gm,
      '$1Object.defineProperty($2, "$3", { writable: true, configurable: true });\n$&',
    );
    return defined === code ? undefined : { code: defined, map: null };
  },
};

export default defineConfig({
  plugins: [react(), tailwindcss(), d3OnFrozenPrototype],
  // The development server bundles packages apart, where the plugins above do not reach.
  optimizeDeps: { rolldownOptions: { plugins: [d3OnFrozenPrototype] } },
  clearScreen: false,
  server: { port: 1420, strictPort: true },
  build: { outDir: "dist" },
  test: {
    environment: "jsdom",
    setupFiles: ["./src/setup.ts"],
    globals: true,
    // Loaded through the plugin above, as in the app.
    server: { deps: { inline: [/d3-/, /@xyflow/] } },
    // A test that clicks through a page takes seconds where many packages are tested at once.
    testTimeout: 30_000,
    coverage: { ...coverage, exclude: [...coverage.exclude, "src/main.tsx", "src/**/sample.ts"] },
  },
});
