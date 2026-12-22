import { readdir, readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { promisify } from "node:util";
import { gzip } from "node:zlib";
import { build } from "vite";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";

// SENTRY_SOURCEMAPS=1 also writes hidden source maps (no sourceMappingURL in the bundles) for the deploy to upload to
// Sentry and then delete before publishing; the upload and its token live with the cloud deploy, not here.
await build({
  root: import.meta.dirname,
  configFile: false,
  plugins: [react(), tailwindcss()],
  build: {
    outDir: "dist",
    emptyOutDir: true,
    sourcemap: process.env.SENTRY_SOURCEMAPS === "1" ? "hidden" : false,
    rolldownOptions: {
      output: {
        codeSplitting: {
          // The pages that load on their own share icons, and each shared icon would be a file, and a request, of its own.
          groups: [{ name: "icons", test: /node_modules\/lucide-react\// }],
        },
      },
    },
  },
});

// The console the server itself hands out (a self-hosted install, VITE_RUNTIME_CONFIG=1) has no CDN in front to
// compress it: put a .gz beside each file, which services/server/src/console.rs answers with. A cloud build leaves it
// to the CDN.
if (process.env.VITE_RUNTIME_CONFIG === "1") {
  const assets = join(import.meta.dirname, "dist/assets");
  await Promise.all(
    (await readdir(assets))
      .filter((f) => /\.(js|css|svg|json|wasm)$/.test(f))
      .map(async (f) => {
        const body = await readFile(join(assets, f));
        const small = await promisify(gzip)(body, { level: 9 });
        if (small.length < body.length * 0.9) await writeFile(join(assets, `${f}.gz`), small);
      }),
  );
}
