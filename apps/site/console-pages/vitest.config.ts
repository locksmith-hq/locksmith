import { join } from "node:path";
import { defineConfig } from "vitest/config";
import web from "../../web/vite.config";

// The console's own test setup, running draw.tsx in place of its tests.
export default defineConfig({
  ...web,
  root: join(import.meta.dirname, "../../web"),
  server: { fs: { strict: false } },
  test: { ...web.test, include: ["../site/console-pages/draw.tsx"], coverage: { enabled: false } },
});
