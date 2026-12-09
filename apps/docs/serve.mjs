// Serves dist/ the way a static host does: `/a/b/` is `a/b/index.html`, and an address with no file gets 404.html
// with status 404. For local previews and the Playwright tests (tests/playwright, project `docs`).
//   node serve.mjs [port]   (default 4321)
import { createReadStream, existsSync, statSync } from "node:fs";
import { createServer } from "node:http";
import { extname, join, normalize } from "node:path";

const dist = join(import.meta.dirname, "dist");
const port = Number(process.argv[2] ?? process.env.PORT ?? 4321);
const TYPES = {
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".json": "application/json",
  ".svg": "image/svg+xml",
  ".woff2": "font/woff2",
  ".woff": "font/woff",
  ".xml": "application/xml",
  ".txt": "text/plain; charset=utf-8",
  ".md": "text/markdown; charset=utf-8",
  ".png": "image/png",
};

function fileFor(url) {
  const path = normalize(decodeURIComponent(new URL(url, "http://x").pathname)).replace(/^(\.\.[/\\])+/, "");
  const file = join(dist, path);
  if (!file.startsWith(dist)) return null;
  if (existsSync(file) && statSync(file).isFile()) return file;
  if (existsSync(join(file, "index.html"))) return join(file, "index.html");
  return null;
}

createServer((req, res) => {
  const file = fileFor(req.url ?? "/");
  const status = file ? 200 : 404;
  const target = file ?? join(dist, "404.html");
  res.writeHead(status, { "content-type": TYPES[extname(target)] ?? "application/octet-stream" });
  createReadStream(target).pipe(res);
}).listen(port, "127.0.0.1", () => console.log(`docs: http://127.0.0.1:${port}`));
