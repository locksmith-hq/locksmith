// The HTTP side of the docs MCP server: origin, method, rate limit, size cap, edge cache; worker/index.mjs is the
// Worker that calls it, worker/mcp.mjs the protocol.
import { engineFor, handle } from "./mcp.mjs";

export const MAX_BODY = 16 * 1024;
const CACHE_SECONDS = 3600;

/** The index this isolate serves, loaded once from the site's own assets. */
let loaded = null;

async function loadIndex(env, origin) {
  if (!loaded) {
    loaded = (async () => {
      const res = await env.ASSETS.fetch(new Request(`${origin}/docs-index.json`));
      if (!res.ok) throw new Error(`docs-index.json: HTTP ${res.status}`);
      const index = await res.json();
      return { index, engine: engineFor(index) };
    })();
    loaded.catch(() => {
      loaded = null;
    });
  }
  return loaded;
}

const json = (status, body, extra = {}) =>
  new Response(body === null ? null : JSON.stringify(body), {
    status,
    headers: {
      ...(body === null ? {} : { "content-type": "application/json" }),
      "cache-control": "no-store",
      "x-content-type-options": "nosniff",
      ...extra,
    },
  });

const rpcError = (status, code, message, extra) =>
  json(status, { jsonrpc: "2.0", id: null, error: { code, message } }, extra);

/** The origins a browser may call /mcp from: this site's own. Other clients send no Origin. */
export function originAllowed(origin, self) {
  return origin === null || origin === self;
}

/** The address an IP is counted under: the whole address for IPv4, its /64 for IPv6 (one host holds a /64). */
export function clientKey(ip) {
  if (!ip) return "unknown";
  if (!ip.includes(":")) return ip;
  // Expand `::` first: in a compressed address the first four fields are not always the /64.
  const [head, tail] = ip.toLowerCase().split("::");
  const left = head ? head.split(":") : [];
  const right = tail === undefined ? [] : tail ? tail.split(":") : [];
  const groups =
    tail === undefined ? left : [...left, ...Array(Math.max(0, 8 - left.length - right.length)).fill("0"), ...right];
  return groups
    .slice(0, 4)
    .map((g) => g.replace(/^0+(?=.)/, ""))
    .join(":");
}

/** A cache key for a tools/call: the tool, its arguments and the docs version, as a URL on this site. */
async function cacheKey(origin, version, name, args) {
  const data = new TextEncoder().encode(JSON.stringify([version, name, args]));
  const hash = [...new Uint8Array(await crypto.subtle.digest("SHA-256", data))]
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
  return new Request(`${origin}/mcp-cache/${hash}`);
}

export async function serveMcp(request, env, ctx) {
  const url = new URL(request.url);
  if (!originAllowed(request.headers.get("origin"), url.origin)) {
    return rpcError(403, -32600, "Origin not allowed");
  }
  if (request.method !== "POST") {
    return json(405, null, { allow: "POST" });
  }
  if (env.MCP_RATE_LIMIT) {
    const key = clientKey(request.headers.get("cf-connecting-ip"));
    const { success } = await env.MCP_RATE_LIMIT.limit({ key });
    if (!success) return rpcError(429, 42900, "Too many requests: try again in a minute", { "retry-after": "60" });
  }
  const length = Number(request.headers.get("content-length") ?? 0);
  if (length > MAX_BODY) return rpcError(413, -32600, "Request too large");
  const raw = await request.text();
  if (raw.length > MAX_BODY) return rpcError(413, -32600, "Request too large");
  let msg;
  try {
    msg = JSON.parse(raw);
  } catch {
    return rpcError(400, -32700, "Parse error");
  }

  const { index, engine } = await loadIndex(env, url.origin);
  const readResource = async (page) => {
    const res = await env.ASSETS.fetch(new Request(page.markdown_url.replace(/^https?:\/\/[^/]+/, url.origin)));
    return res.ok ? res.text() : null;
  };
  const context = { index, engine, readResource };

  // A repeated tool call is answered from the edge cache: same tool, arguments and docs version, same result. The
  // request is still checked (version, headers) before the cache is asked.
  const cache = globalThis.caches?.default;
  if (cache) {
    context.cachedTool = async (name, args, run) => {
      const key = await cacheKey(url.origin, index.version, name, args);
      const hit = await cache.match(key);
      if (hit) return hit.json();
      const result = run();
      if (!result.isError) {
        const stored = new Response(JSON.stringify(result), {
          headers: { "content-type": "application/json", "cache-control": `public, max-age=${CACHE_SECONDS}` },
        });
        ctx?.waitUntil?.(cache.put(key, stored));
      }
      return result;
    };
  }

  const out = await handle(context, msg, request.headers);
  return json(out.status, out.body);
}
