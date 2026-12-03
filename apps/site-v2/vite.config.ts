import { defineConfig } from "vitest/config";

// The second take on the landing page: one static page with no framework, built to dist/. Where it is hosted is
// not decided here (deploys live in the private repo); VITE_WAITLIST_URL names the endpoint the form posts to.
export default defineConfig({
  build: { outDir: "dist" },
  server: { port: 5175, strictPort: true },
});
