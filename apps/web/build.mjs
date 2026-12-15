import { build } from "vite";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";

// SENTRY_SOURCEMAPS=1 also writes hidden source maps (no sourceMappingURL in the bundles) for the deploy to upload to
// Sentry and then delete before publishing; the upload and its token live with the cloud deploy, not here.
await build({
  root: import.meta.dirname,
  configFile: false,
  plugins: [react(), tailwindcss()],
  build: { outDir: "dist", emptyOutDir: true, sourcemap: process.env.SENTRY_SOURCEMAPS === "1" ? "hidden" : false },
});
