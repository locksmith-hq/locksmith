// Upstream services the gateway relays to, run inside the test worker so a test can see exactly what reached them.
// Bindings take https origins only and the gateway checks certificates, so the mocks serve TLS from the local CA of
// stacks/mock-tls.sh, on 127.0.0.1 (a gateway the fixtures start may reach it: LOCKSMITH_GATEWAY_INTERNAL_HOSTS).
import { readFileSync } from "node:fs";
import { createServer, type Server } from "node:https";
import type { AddressInfo } from "node:net";
import { MOCK_TLS } from "../stacks";

/** One request the upstream received. Its headers hold whatever the gateway injected: never print them. */
export type Received = { method: string; path: string; headers: Record<string, string>; body: string };

export type Upstream = {
  /** `https://127.0.0.1:<port>`, the origin a binding names. */
  origin: string;
  /** Requests received on `path` (with its query) since the worker started. */
  received: (path: string) => Received[];
};

/** Answers every request with 200 and a JSON body that says what arrived: method, path, header names. */
export async function startEcho(): Promise<{ upstream: Upstream; close: () => Promise<void> }> {
  const log: Received[] = [];
  const server: Server = createServer(
    { cert: readFileSync(`${MOCK_TLS}/chain.pem`), key: readFileSync(`${MOCK_TLS}/leaf.key`) },
    (req, res) => {
      const chunks: Buffer[] = [];
      req.on("data", (c: Buffer) => chunks.push(c));
      req.on("end", () => {
        const headers = Object.fromEntries(
          Object.entries(req.headers).map(([k, v]) => [k, Array.isArray(v) ? v.join(", ") : (v ?? "")]),
        );
        log.push({ method: req.method ?? "", path: req.url ?? "", headers, body: Buffer.concat(chunks).toString() });
        // `/reflect…` sends the injected `x-e2e` value back, as a careless upstream would: the gateway must not pass it on.
        const reflected = req.url?.startsWith("/reflect") ? { reflected: headers["x-e2e"] ?? "" } : {};
        const out = JSON.stringify({
          method: req.method,
          path: req.url,
          header_names: Object.keys(headers).sort(),
          ...reflected,
        });
        res.writeHead(200, { "content-type": "application/json" }).end(out);
      });
    },
  );
  await new Promise<void>((ok) => server.listen(0, "127.0.0.1", ok));
  const { port } = server.address() as AddressInfo;
  return {
    upstream: { origin: `https://127.0.0.1:${port}`, received: (path) => log.filter((r) => r.path === path) },
    close: () => new Promise((ok) => server.close(() => ok())),
  };
}
