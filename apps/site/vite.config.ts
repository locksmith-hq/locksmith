import { defineConfig } from "vitest/config";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";

// The site: the home page and two pages of its own (products/, pricing/), built to dist/. Where it is hosted is not decided here (.github/workflows/
// site-deploy.yml publishes it); VITE_WAITLIST_URL names the endpoint the waiting list form posts to.
export default defineConfig({
  plugins: [react(), tailwindcss()],
  build: {
    outDir: "dist",
    rollupOptions: {
      input: [
        "index.html",
        "products/index.html",
        // One page for each product in content.ts.
        ...["console", "desktop", "cli", "gateway", "mcp", "plugins", "action", "sdk"].map(
          (id) => `products/${id}/index.html`,
        ),
        "pricing/index.html",
      ],
    },
  },
  server: { port: 5174, strictPort: true },
  test: { environment: "jsdom", setupFiles: ["./src/setup.ts"], globals: true },
});
