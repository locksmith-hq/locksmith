// Upstream services the gateway relays to, run inside the test worker so a test can see exactly what reached them.
// Bindings take https origins only and the gateway checks certificates, so the mocks serve TLS from the local CA of
// stacks/mock-tls.sh, on 127.0.0.1 (a gateway the fixtures start may reach it: LOCKSMITH_GATEWAY_INTERNAL_HOSTS).
import { readFileSync } from "node:fs";
import { createServer, type Server } from "node:https";
import type { AddressInfo } from "node:net";
import { Server as McpServer } from "@modelcontextprotocol/sdk/server/index.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import { CallToolRequestSchema, ListToolsRequestSchema } from "@modelcontextprotocol/sdk/types.js";
import { MOCK_TLS } from "../stacks";

/** One request the upstream received: header names only, so no test can print what the gateway injected. */
export type Received = { method: string; path: string; headerNames: string[] };

export type Upstream = {
  /** `https://127.0.0.1:<port>`, the origin a binding names. */
  origin: string;
  /** Requests received on `path` (with its query) since the worker started. */
  received: (path: string) => Received[];
  /** Whether every request on `path` carried `header` with exactly `value` (and there was at least one). */
  carried: (path: string, header: string, value: string) => boolean;
};

type Logged = { method: string; path: string; headers: Record<string, string> };

/** Answers every request with 200 and a JSON body that says what arrived: method, path, header names. */
export async function startEcho(): Promise<{ upstream: Upstream; close: () => Promise<void> }> {
  const log: Logged[] = [];
  const server: Server = createServer(
    { cert: readFileSync(`${MOCK_TLS}/chain.pem`), key: readFileSync(`${MOCK_TLS}/leaf.key`) },
    (req, res) => {
      const chunks: Buffer[] = [];
      req.on("data", (c: Buffer) => chunks.push(c));
      req.on("end", () => {
        const headers = Object.fromEntries(
          Object.entries(req.headers).map(([k, v]) => [k, Array.isArray(v) ? v.join(", ") : (v ?? "")]),
        );
        log.push({ method: req.method ?? "", path: req.url ?? "", headers });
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
    upstream: {
      origin: `https://127.0.0.1:${port}`,
      received: (path) =>
        log
          .filter((r) => r.path === path)
          .map((r) => ({ method: r.method, path: r.path, headerNames: Object.keys(r.headers).sort() })),
      carried: (path, header, value) => {
        const hits = log.filter((r) => r.path === path);
        return hits.length > 0 && hits.every((r) => r.headers[header.toLowerCase()] === value);
      },
    },
    close: () => new Promise((ok) => server.close(() => ok())),
  };
}

/** A fake MCP server: what a third-party MCP server would be, with tools of each risk. */
export type McpUpstream = {
  /** `https://127.0.0.1:<port>/mcp`, the address a workspace connects. */
  url: string;
  /** Tool calls received, by tool name (arguments are not kept). */
  calls: (tool: string) => number;
  /** Whether the last call of `tool` carried `Authorization` with exactly `value` (compared, never kept for printing). */
  lastCallAuthorized: (tool: string, value: string) => boolean;
};

/** The fake server's tools: `echo` reads (returns its text), `delete_repository` destroys. */
export const MCP_TOOLS = [
  {
    name: "echo",
    description: "Return the text argument.",
    inputSchema: { type: "object" as const, properties: { text: { type: "string" } } },
    annotations: { readOnlyHint: true },
  },
  {
    name: "delete_repository",
    description: "Delete a repository.",
    inputSchema: { type: "object" as const, properties: {} },
    annotations: { destructiveHint: true },
  },
];

/** Serves the official MCP SDK's server, stateless, over HTTPS from the local CA. */
export async function startMcp(): Promise<{ mcp: McpUpstream; close: () => Promise<void> }> {
  const calls: { tool: string; authorization: string }[] = [];
  const server: Server = createServer(
    { cert: readFileSync(`${MOCK_TLS}/chain.pem`), key: readFileSync(`${MOCK_TLS}/leaf.key`) },
    (req, res) => {
      const chunks: Buffer[] = [];
      req.on("data", (c: Buffer) => chunks.push(c));
      req.on("end", async () => {
        const mcp = new McpServer({ name: "fake-upstream", version: "1" }, { capabilities: { tools: {} } });
        mcp.setRequestHandler(ListToolsRequestSchema, async () => ({ tools: MCP_TOOLS }));
        mcp.setRequestHandler(CallToolRequestSchema, async (r) => {
          calls.push({ tool: r.params.name, authorization: String(req.headers.authorization ?? "") });
          const text = r.params.name === "echo" ? String(r.params.arguments?.text ?? "") : "done";
          return { content: [{ type: "text", text }] };
        });
        const transport = new StreamableHTTPServerTransport({ enableJsonResponse: true });
        res.on("close", () => void transport.close().then(() => mcp.close()));
        await mcp.connect(transport);
        const body = chunks.length ? JSON.parse(Buffer.concat(chunks).toString()) : undefined;
        await transport.handleRequest(req, res, body);
      });
    },
  );
  await new Promise<void>((ok) => server.listen(0, "127.0.0.1", ok));
  const { port } = server.address() as AddressInfo;
  return {
    mcp: {
      url: `https://127.0.0.1:${port}/mcp`,
      calls: (tool) => calls.filter((c) => c.tool === tool).length,
      lastCallAuthorized: (tool, value) => calls.filter((c) => c.tool === tool).at(-1)?.authorization === value,
    },
    close: () => new Promise((ok) => server.close(() => ok())),
  };
}
