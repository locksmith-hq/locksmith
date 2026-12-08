import { defineConfig } from "vitest/config";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";

export default defineConfig({
  plugins: [react(), tailwindcss()],
  build: { outDir: "dist" },
  // With VITE_API_URL=/ the console calls /v1 on this origin, so the browser needs no CORS; API_PROXY is where it goes
  // (the Rust API, `locksmith-api`).
  server: {
    port: 5173,
    strictPort: true,
    proxy: {
      "/v1": process.env.API_PROXY ?? "http://127.0.0.1:8080",
      // Keycloak's pages, so sign-in and sign-up stay on this origin (see the keycloak service in infra/compose). The
      // Host header is kept, so the endpoints Keycloak advertises from here are on this origin too.
      ...Object.fromEntries(
        ["/realms", "/resources"].map((p) => [
          p,
          { target: process.env.KEYCLOAK_PROXY ?? "http://127.0.0.1:8180", changeOrigin: false },
        ]),
      ),
    },
  },
  test: {
    exclude: ["e2e/**", "e2e-selfhost/**", "node_modules/**"],
    environment: "jsdom",
    setupFiles: ["./src/setup.ts"],
    globals: true,
  },
});
