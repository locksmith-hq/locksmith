import { defineConfig } from "vitest/config";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";
import { coverage } from "../../scripts/web-coverage";

export default defineConfig({
  plugins: [react(), tailwindcss()],
  clearScreen: false,
  server: { port: 1420, strictPort: true },
  build: { outDir: "dist" },
  test: {
    environment: "jsdom",
    setupFiles: ["./src/setup.ts"],
    globals: true,
    coverage: { ...coverage, exclude: [...coverage.exclude, "src/main.tsx", "src/**/sample.ts"] },
  },
});
