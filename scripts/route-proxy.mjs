#!/usr/bin/env node
// Route proxy (change b1-nestjs-api, task 7.1): sends each request to the Rust or the Node API
// by `apps/api/route-table.json`. Unknown paths go to Rust (the default owner).
// Usage: route-proxy.mjs --listen 8200 --rust http://127.0.0.1:8080 --nest http://127.0.0.1:3100
import { readFileSync } from "node:fs";
import http from "node:http";

const arg = (n, d) => {
  const i = process.argv.indexOf(`--${n}`);
  return i > 0 ? process.argv[i + 1] : d;
};
const table = JSON.parse(readFileSync(new URL("../apps/api/route-table.json", import.meta.url), "utf8"));
const upstream = { rust: new URL(arg("rust", "http://127.0.0.1:8080")), nest: new URL(arg("nest", "http://127.0.0.1:3100")) };

const rules = table.routes.map((r) => ({
  method: r.method,
  owner: r.owner,
  re: new RegExp(`^${r.path.replace(/[.*+?^$()|[\]\\]/g, "\\$&").replace(/\{[^}]+\}/g, "[^/]+")}/?$`),
}));

export function ownerOf(method, pathname) {
  return rules.find((r) => r.method === method && r.re.test(pathname))?.owner ?? "rust";
}

if (import.meta.url === `file://${process.argv[1]}`) {
  http
    .createServer((req, res) => {
      const target = upstream[ownerOf(req.method, new URL(req.url, "http://x").pathname)];
      const out = http.request(
        { host: target.hostname, port: target.port, path: req.url, method: req.method, headers: req.headers },
        (up) => {
          res.writeHead(up.statusCode, up.headers);
          up.pipe(res);
        },
      );
      out.on("error", () => {
        res.writeHead(502).end();
      });
      req.pipe(out);
    })
    .listen(Number(arg("listen", "8200")), "127.0.0.1");
}
