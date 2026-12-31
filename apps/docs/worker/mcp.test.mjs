import assert from "node:assert/strict";
import { test } from "node:test";

import { docsIndex } from "../build.mjs";
import { clientKey, MAX_BODY, originAllowed, serveMcp } from "./http.mjs";
import { LEGACY, MODERN, handle, locatePage, readPage } from "./mcp.mjs";
import { buildSearch, search, words } from "./search.mjs";

const SITE = "https://docs.test";
const page = (route, title, body, extra = {}) => ({
  route,
  file: `${route.slice(1, -1)}.md`,
  title,
  description: `About ${title}.`,
  plans: [],
  runs: [],
  status: null,
  since: null,
  updated: null,
  body,
  ...extra,
});
const PAGES = [
  page(
    "/agent-gateway/sessions/",
    "Sessions",
    "Give an agent a bounded session.\n\n## Revoke a session\n\nRevoke it at once from the console.\n\n```bash\nsmith session revoke ses_123\n```\n\n### Revoke every session\n\nUse pause.\n\n## Lifetimes\n\nA session lasts at most a day.\n",
  ),
  page(
    "/sign-in/single-sign-on/",
    "Single sign-on (SSO)",
    "Sign in with your company identity provider.\n\n## SCIM provisioning\n\nUsers and groups come from SCIM.\n",
    { plans: ["enterprise"], runs: ["self-hosted"] },
  ),
];
const INDEX = docsIndex(PAGES, {
  site: `${SITE}/`,
  version: "0.1.1",
  facts: (p) => ({
    url: `${SITE}${p.route}`,
    markdownUrl: `${SITE}${p.route.replace(/\/$/, "")}.md`,
    section: p.route.startsWith("/sign-in/") ? "Sign-in" : "Agent gateway",
    version: "0.1.1",
  }),
  body: (p) => p.body,
  sections: [],
  sectionOf: (r) => (r.startsWith("/sign-in/") ? "Sign-in" : "Agent gateway"),
});

let engine;
const ctx = {
  index: INDEX,
  engine: () => (engine ??= buildSearch(INDEX)),
  readResource: async (p) => `# ${p.title}\n`,
};
const legacy = new Headers();
const modernHeaders = (method, name) =>
  new Headers({ "mcp-protocol-version": MODERN, "mcp-method": method, ...(name ? { "mcp-name": name } : {}) });
const meta = { "io.modelcontextprotocol/protocolVersion": MODERN, "io.modelcontextprotocol/clientCapabilities": {} };
const call = (name, args, id = 1) => ({ jsonrpc: "2.0", id, method: "tools/call", params: { name, arguments: args } });

test("words drop common words and plural s", () => {
  assert.deepEqual(words("How do I revoke the Sessions?"), ["revoke", "session"]);
});

test("search finds the section and the code block, with the page's facts", () => {
  const results = search(ctx.engine(), "revoke session");
  assert.equal(results[0].page.title, "Sessions");
  assert.ok(results.some((r) => r.kind === "code" && r.body.includes("smith session revoke")));
  assert.ok(results.some((r) => r.url === `${SITE}/agent-gateway/sessions/#revoke-a-session`));
});

test("search filters by plan and where a page runs", () => {
  assert.equal(search(ctx.engine(), "scim", { plan: "free" }).length, 0);
  assert.equal(search(ctx.engine(), "scim", { plan: "enterprise" })[0].page.title, "Single sign-on (SSO)");
  assert.equal(search(ctx.engine(), "scim", { runs: "cloud" }).length, 0);
});

test("a page is found by URL, Markdown URL or path, with its anchor", () => {
  for (const ref of [
    `${SITE}/agent-gateway/sessions/#lifetimes`,
    `${SITE}/agent-gateway/sessions.md#lifetimes`,
    "agent-gateway/sessions#lifetimes",
  ]) {
    const found = locatePage(INDEX, ref);
    assert.equal(found.page.title, "Sessions", ref);
    assert.equal(found.anchor, "lifetimes", ref);
  }
  assert.equal(locatePage(INDEX, "/nope/"), null);
  assert.equal(locatePage(INDEX, "/agent-gateway/sessions/#%E0"), null);
  assert.equal(locatePage(INDEX, "/agent-gateway/sessions/#%"), null);
});

test("a section is read with the sections under it, and a cut lists what is left", () => {
  const p = INDEX.pages[0];
  const one = readPage(p, "revoke-a-session", 4000);
  assert.match(one.markdown, /### Revoke every session/);
  assert.doesNotMatch(one.markdown, /## Lifetimes/);
  const cut = readPage(p, "", 500);
  assert.equal(cut.truncated, false);
  assert.equal(readPage(p, "nope", 4000), null);
});

test("legacy clients initialize and are offered a revision we speak", async () => {
  const out = await handle(
    ctx,
    { jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2024-01-01", capabilities: {} } },
    legacy,
  );
  assert.equal(out.status, 200);
  assert.equal(out.body.result.protocolVersion, LEGACY[0]);
  assert.match(out.body.result.instructions, /Never ask a person to paste a secret/);
  const same = await handle(
    ctx,
    { jsonrpc: "2.0", id: 2, method: "initialize", params: { protocolVersion: "2025-06-18" } },
    legacy,
  );
  assert.equal(same.body.result.protocolVersion, "2025-06-18");
});

test("modern clients discover the server and call tools without a session", async () => {
  const d = await handle(
    ctx,
    { jsonrpc: "2.0", id: "d", method: "server/discover", params: { _meta: meta } },
    modernHeaders("server/discover"),
  );
  assert.equal(d.status, 200);
  assert.equal(d.body.result.resultType, "complete");
  assert.deepEqual(d.body.result.supportedVersions, [MODERN]);
  const s = await handle(
    ctx,
    {
      ...call("search_docs", { query: "scim" }),
      params: { name: "search_docs", arguments: { query: "scim" }, _meta: meta },
    },
    modernHeaders("tools/call", "search_docs"),
  );
  assert.equal(s.status, 200);
  assert.equal(s.body.result.structuredContent.results[0].title, "Single sign-on (SSO)");
});

test("a modern request whose headers do not repeat the body is refused", async () => {
  const msg = { jsonrpc: "2.0", id: 1, method: "tools/list", params: { _meta: meta } };
  const out = await handle(ctx, msg, modernHeaders("tools/call"));
  assert.equal(out.status, 400);
  assert.equal(out.body.error.code, -32020);
  const name = await handle(
    ctx,
    { ...call("search_docs", { query: "x" }), params: { name: "search_docs", arguments: { query: "x" }, _meta: meta } },
    modernHeaders("tools/call", "fetch_doc"),
  );
  assert.equal(name.body.error.code, -32020);
});

test("an unknown modern version gets the versions we speak", async () => {
  const out = await handle(
    ctx,
    {
      jsonrpc: "2.0",
      id: 1,
      method: "tools/list",
      params: { _meta: { ...meta, "io.modelcontextprotocol/protocolVersion": "2099-01-01" } },
    },
    new Headers({ "mcp-protocol-version": "2099-01-01", "mcp-method": "tools/list" }),
  );
  assert.equal(out.status, 400);
  assert.equal(out.body.error.code, -32022);
  assert.deepEqual(out.body.error.data.supported, [MODERN, ...LEGACY]);
});

test("a malformed anchor is a tool error, not a crash", async () => {
  const out = await handle(ctx, call("fetch_doc", { page: "/agent-gateway/sessions/#%E0" }), legacy);
  assert.equal(out.status, 200);
  assert.equal(out.body.result.isError, true);
});

test("bad tool arguments come back as a tool error the model can read", async () => {
  const long = await handle(ctx, call("search_docs", { query: "x".repeat(201) }), legacy);
  assert.equal(long.body.result.isError, true);
  const big = await handle(ctx, call("search_docs", { query: "scim", limit: 50 }), legacy);
  assert.equal(big.body.result.isError, true);
  const missing = await handle(ctx, call("fetch_doc", { page: "/nope/" }), legacy);
  assert.equal(missing.body.result.isError, true);
});

test("notifications get no body, batches and unknown methods are refused", async () => {
  assert.deepEqual(await handle(ctx, { jsonrpc: "2.0", method: "notifications/initialized" }, legacy), {
    status: 202,
    body: null,
  });
  assert.equal((await handle(ctx, [{ jsonrpc: "2.0", id: 1, method: "ping" }], legacy)).body.error.code, -32600);
  assert.equal((await handle(ctx, { jsonrpc: "2.0", id: 1, method: "sampling/x" }, legacy)).body.error.code, -32601);
});

test("each page's Markdown copy is a resource", async () => {
  const list = await handle(ctx, { jsonrpc: "2.0", id: 1, method: "resources/list" }, legacy);
  assert.equal(list.body.result.resources[0].mimeType, "text/markdown");
  const read = await handle(
    ctx,
    { jsonrpc: "2.0", id: 2, method: "resources/read", params: { uri: `${SITE}/agent-gateway/sessions.md` } },
    legacy,
  );
  assert.equal(read.body.result.contents[0].text, "# Sessions\n");
  const failed = await handle(
    { ...ctx, readResource: async () => null },
    { jsonrpc: "2.0", id: 3, method: "resources/read", params: { uri: `${SITE}/agent-gateway/sessions.md` } },
    legacy,
  );
  assert.equal(failed.body.error.code, -32603);
});

// The HTTP layer, with the site's assets and the rate limit faked.
const env = (allow = true) => ({
  ASSETS: {
    fetch: async (req) =>
      new URL(req.url).pathname === "/docs-index.json" ? Response.json(INDEX) : new Response("# Sessions\n"),
  },
  MCP_RATE_LIMIT: { limit: async () => ({ success: allow }) },
});
const post = (body, headers = {}) =>
  new Request(`${SITE}/mcp`, {
    method: "POST",
    headers: { "content-type": "application/json", accept: "application/json, text/event-stream", ...headers },
    body: typeof body === "string" ? body : JSON.stringify(body),
  });

test("over HTTP: POST answers, GET is refused, a foreign origin is refused", async () => {
  const ok = await serveMcp(post({ jsonrpc: "2.0", id: 1, method: "tools/list" }), env());
  assert.equal(ok.status, 200);
  assert.equal((await ok.json()).result.tools.length, 3);
  assert.equal((await serveMcp(new Request(`${SITE}/mcp`), env())).status, 405);
  const foreign = await serveMcp(
    post({ jsonrpc: "2.0", id: 1, method: "ping" }, { origin: "https://evil.test" }),
    env(),
  );
  assert.equal(foreign.status, 403);
  assert.ok(originAllowed(SITE, SITE));
  assert.ok(originAllowed(null, SITE));
});

test("over HTTP: the rate limit, the size cap and bad JSON are refused before any work", async () => {
  assert.equal((await serveMcp(post({ jsonrpc: "2.0", id: 1, method: "ping" }), env(false))).status, 429);
  assert.equal((await serveMcp(post("x".repeat(MAX_BODY + 1)), env())).status, 413);
  assert.equal((await serveMcp(post("{"), env())).status, 400);
});

test("clients are counted per IPv4 address and per IPv6 /64", () => {
  assert.equal(clientKey("203.0.113.9"), "203.0.113.9");
  assert.equal(clientKey("2001:db8:1:2:3:4:5:6"), "2001:db8:1:2");
  // Compressed addresses in one /64 share a key, however the zeros are written.
  assert.equal(clientKey("2001:db8::1"), "2001:db8:0:0");
  assert.equal(clientKey("2001:db8::2"), "2001:db8:0:0");
  assert.equal(clientKey("2001:DB8:0:0:0:0:0:3"), "2001:db8:0:0");
  assert.equal(clientKey("2001:db8:0:5::9"), "2001:db8:0:5");
  assert.equal(clientKey("::1"), "0:0:0:0");
  assert.equal(clientKey(null), "unknown");
});

test("a page about a coming release says it is not out yet", () => {
  const waits = { ...INDEX.pages[0], coming_in: "0.2.0" };
  assert.match(readPage(waits, "", 1000).markdown, /Coming in 0\.2\.0, not released yet\./);
  assert.doesNotMatch(readPage(INDEX.pages[0], "", 1000).markdown, /not released yet/);
});

test("search and the outline say which release a feature waits for", async () => {
  const index = { ...INDEX, pages: INDEX.pages.map((p, i) => (i ? p : { ...p, coming_in: "0.2.0" })) };
  const waiting = { ...ctx, index, engine: () => buildSearch(index) };
  for (const [name, args, list] of [
    ["search_docs", { query: "revoke session" }, "results"],
    ["docs_outline", {}, "pages"],
  ]) {
    const { result } = (await handle(waiting, call(name, args), legacy)).body;
    assert.match(result.content[0].text, /Coming in 0\.2\.0, not released yet\./);
    assert.equal(result.structuredContent[list][0].coming_in, "0.2.0");
    assert.ok(result.structuredContent[list].every((p) => p.title === "Sessions" || !("coming_in" in p)));
  }
});
