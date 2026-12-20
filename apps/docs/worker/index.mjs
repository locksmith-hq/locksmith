// The docs site on Cloudflare: static assets, plus the public docs MCP server at /mcp. Only /mcp runs this code
// (`run_worker_first` in wrangler.jsonc); every page, Markdown copy and llms.txt is a static asset, served free, and
// keeps working if this Worker is ever stopped (a Cloudflare spending limit stops Worker code, never assets).
//
// The server is read-only and public, with no sign-in. It holds no secret and reaches nothing but this site's own
// docs-index.json and Markdown copies. What keeps it cheap and hard to abuse, outermost first:
//   1. a Cloudflare rate limiting rule on /mcp (dashboard, per IP), which drops floods before this code runs;
//   2. the MCP_RATE_LIMIT binding below, per IP, as a second layer (approximate: counted per Cloudflare location);
//   3. POST only, one JSON-RPC message of at most 16 KB per request, capped arguments (worker/mcp.mjs LIMITS);
//   4. tool results cached at the edge (Cache API) for an hour per docs version, so a repeated call costs no search;
//   5. no model and no external service in any call: search is BM25 over the index, in memory (worker/search.mjs).
// Queries are never logged: an agent may paste a secret into one.
import { serveMcp } from "./http.mjs";

// A Worker module may only export handlers, so the testable parts live in worker/http.mjs.
export default {
  async fetch(request, env, ctx) {
    const { pathname } = new URL(request.url);
    if (pathname === "/mcp" || pathname === "/mcp/") {
      try {
        return await serveMcp(request, env, ctx);
      } catch {
        // Anything unexpected is a JSON-RPC error, never Cloudflare's error page; nothing about it is logged.
        return Response.json(
          { jsonrpc: "2.0", id: null, error: { code: -32603, message: "Internal error" } },
          { status: 500 },
        );
      }
    }
    return env.ASSETS.fetch(request);
  },
};
